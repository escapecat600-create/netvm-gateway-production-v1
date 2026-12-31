"""Static role checks and an isolated model of the OpenBSD rollback worker."""
import base64
from contextlib import chdir
import importlib.util
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from jinja2 import Environment, StrictUndefined
import yaml


ANSIBLE = Path(__file__).resolve().parents[1]/'ansible'
sys.path.insert(0,str(ANSIBLE.parent/'scripts'))
ROLE = ANSIBLE/'roles/openbsd_socks'
IP, PORT = '10.137.0.45', '2048'
SPEC = importlib.util.spec_from_file_location('openbsd_activation', ROLE/'files/activate.py')
worker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(worker)


class Role(unittest.TestCase):
    def setUp(self):
        self.tasks = yaml.safe_load((ROLE/'tasks/main.yml').read_text())
        self.jinja = Environment(undefined=StrictUndefined)
        self.settings = dict(lan_ip=IP, socks_port=int(PORT), wan_ip='10.137.1.2',
                             upstream_dns='9.9.9.9', allow_direct_dns=False,
                             netvm_socks_deny=['blocked.test','192.0.2.0/24'])

    def test_isolated_playbook_bootstrap_and_signed_source_order(self):
        play, = yaml.safe_load((ANSIBLE/'openbsd.yml').read_text())
        self.assertEqual(play['hosts'],'sys-firewall')
        self.assertFalse(play['gather_facts'])
        self.assertEqual(play['roles'],['openbsd_socks'])
        flow = []
        for task in self.tasks:
            if 'ansible.builtin.raw' in task:
                body = self.jinja.from_string(task['ansible.builtin.raw']).render(
                    self.settings,upstream_gw='10.137.1.1', netvm_backup={'stdout':'/var/backups/netvm.12345678'})
                subprocess.run(['/bin/sh','-n'],input=body,text=True,check=True)
                flow.append(body)
            if 'ansible.builtin.copy' in task:
                flow.extend('copy '+name for name in task['loop'])
            if 'ansible.builtin.pause' in task:
                flow.append('pause')
        text = '\n'.join(flow)
        steps = ('OpenBSD @RELEASE@ amd64','net.inet.ip.forwarding','net.inet6.ip6.forwarding',
                 'passwordauthentication','kbdinteractiveauthentication','pkg_add -I python%3',
                 'copy 3proxy.tar.gz','copy build.sh','/bin/sh ./build.sh',
                 'activate.py prepare','pause','activate.py confirm')
        offsets = [text.index(step) for step in steps]
        self.assertEqual(offsets,sorted(offsets))
        self.assertNotIn('-D unsigned',text)
        self.assertNotIn('make install',text)
        service = (ROLE/'files/netvmproxy').read_text()
        self.assertIn('daemon_user="_netvmproxy"',service)
        self.assertIn('. /etc/rc.d/rc.subr',service)

    def test_sshd_dump_accepts_openbsd_case_and_rejects_weakened_auth(self):
        body, = [t['ansible.builtin.raw'] for t in self.tasks
                 if 'sshd -T' in t.get('ansible.builtin.raw','')]
        self.assertIn('ssh_config=$(sshd -T)',body)
        program = body.split('$ssh_config',1)[1].split("'",2)[1]
        dump = """PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
"""
        def accepted(text):
            return subprocess.run(['awk',program],input=text,text=True).returncode == 0
        self.assertTrue(accepted(dump))
        self.assertTrue(accepted(dump.lower().replace('prohibit-password','without-password')))
        for field in ('PermitRootLogin prohibit-password','PasswordAuthentication no',
                      'KbdInteractiveAuthentication no','AuthenticationMethods publickey'):
            self.assertFalse(accepted(dump.replace(field,field.split()[0]+' yes')))
        self.assertFalse(accepted(dump.replace('publickey','publickey password')))

    def test_parallel_requires_explicit_boolean_and_matching_wan(self):
        guards = [self.jinja.compile_expression(expr) for expr in
                  self.tasks[0]['ansible.builtin.assert']['that'] if 'netvm_parallel' in expr]
        self.assertTrue(guards)
        def accepted(link,**kwargs):
            return all(check(wan_ip=f'10.137.{link}.2',upstream_gw=f'10.137.{link}.1',**kwargs)
                       for check in guards)
        self.assertTrue(accepted(1))
        self.assertTrue(accepted(1,netvm_parallel=False))
        self.assertTrue(accepted(2,netvm_parallel=True))
        self.assertFalse(accepted(2))
        self.assertFalse(accepted(2,netvm_parallel=False))
        self.assertFalse(accepted(1,netvm_parallel=True))
        self.assertFalse(accepted(3,netvm_parallel=True))
        self.assertFalse(all(check(wan_ip='10.137.2.2',upstream_gw='10.137.1.1',netvm_parallel=True)
                             for check in guards))
        for value in (None,1,0,'true','false'):
            for link in (1,2):
                self.assertFalse(accepted(link,netvm_parallel=value))

    def test_parallel_bootstrap_and_effective_ssh_restrictions(self):
        image = runpy.run_path(str(ANSIBLE.parent/'scripts/openbsd_image.py'))
        key = 'ssh-ed25519 '+base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 '+bytes(range(32))).decode()
        script = image['_script'](IP,key,parallel=True)
        self.assertIn('echo sys-openbsd >/etc/myname',script)
        self.assertIn('inet 10.137.2.2 255.255.255.252',script)
        self.assertIn('block out quick on vio1 inet from any to 10.137.2.0/30',script)
        sshd = script.split("<<'SSHD'\n",1)[1].split('\nSSHD',1)[0]
        settings = dict(self.settings,netvm_parallel=True,upstream_gw='10.137.2.1',wan_ip='10.137.2.2',
                        netvm_backup={'stdout':'/var/backups/netvm.12345678'})
        raw = []
        for task in self.tasks:
            if 'ansible.builtin.raw' in task:
                body = self.jinja.from_string(task['ansible.builtin.raw']).render(settings)
                subprocess.run(['/bin/sh','-n'],input=body,text=True,check=True)
                raw.append(body)
        preflight = raw[0]
        wan_check = preflight.split('$wan"',1)[1].split("'",2)[1]
        for mask,valid in [('0xfffffffc',True),('255.255.255.252',True),('0xffffff00',False)]:
            line = f'inet 10.137.2.2 netmask {mask} broadcast 10.137.2.3\n'
            self.assertEqual(subprocess.run(['awk',wan_check],input=line,text=True).returncode==0,valid)
        self.assertIn('test "$(hostname)" = sys-openbsd',preflight)
        self.assertIn(f'sshd -T -C user=root,addr=10.137.0.2,host=10.137.0.2,laddr={IP},lport=22',preflight)
        programs = [part.split("'",2)[1] for part in preflight.split('$ssh_config')[1:]]
        self.assertEqual(len(programs),2)
        def accepted(dump):
            return all(subprocess.run(['awk',prog],input=dump,text=True).returncode==0 for prog in programs)
        self.assertTrue(accepted(sshd))
        self.assertTrue(accepted(sshd.lower()))
        for directive,unsafe in (('AllowTcpForwarding no','AllowTcpForwarding local'),
                                 ('PermitOpen none','PermitOpen 10.137.1.1:22')):
            self.assertFalse(accepted(sshd.replace(directive,unsafe)))
            self.assertFalse(accepted(sshd.replace(directive,'')))
            self.assertFalse(accepted(sshd+'\n'+unsafe))
        self.assertIn('if ! test -x /usr/local/bin/python3; then\n  pkg_add -I python%3','\n'.join(raw))
        cfg = self.jinja.from_string((ANSIBLE.parent/'services/socks/3proxy.cfg.j2').read_text())
        self.assertIn(f'-p{PORT} -i{IP} -e10.137.2.2',cfg.render(settings))

    def test_pf_normalizes_ipv4_without_relaxing_the_policy(self):
        policy = self.jinja.from_string((ROLE/'templates/pf.conf.j2').read_text()).render(self.settings)
        lines = [s for s in policy.splitlines() if s and not s.startswith('#')]
        self.assertEqual(lines[:6],['set block-policy drop','set reassemble yes','set skip on lo0',
                         'match inet all scrub (random-id)',
                         'match inet proto tcp all scrub (random-id reassemble tcp)','block drop log all'])
        self.assertEqual(lines[6:],[
            f'pass in quick on vio0 inet proto tcp from 10.137.0.2 to {IP} port 22 flags S/SA keep state label "netvm-ssh"',
            f'pass in quick on vio0 inet proto icmp from 10.137.0.2 to {IP} keep state',
            f'pass in quick on vio0 inet proto tcp from 10.137.0.2 to {IP} port {PORT} flags S/SA keep state label "netvm-socks"',
            'pass out quick on vio1 inet proto { tcp, udp, icmp } from 10.137.1.2 to any keep state'])
        self.assertNotIn('no-df',policy)
        self.assertNotIn('max-mss',policy)
        pf, = [t['ansible.builtin.template'] for t in self.tasks if
               t.get('ansible.builtin.template',{}).get('src')=='pf.conf.j2']
        self.assertEqual(pf['validate'],'/sbin/pfctl -nf %s')

    def test_parallel_pf_only_external_tcp_and_designated_dns(self):
        template = self.jinja.from_string((ROLE/'templates/pf.conf.j2').read_text())
        policy = template.render(self.settings,netvm_parallel=True,wan_ip='10.137.2.2')
        lines = [s for s in policy.splitlines() if s and not s.startswith('#')]
        self.assertNotIn('set skip on lo0',lines)
        self.assertIn('block drop log all',lines)
        self.assertIn('pass quick on lo0 inet from 127.0.0.0/8 to 127.0.0.0/8',lines)
        table, = [s for s in lines if s.startswith('table <netvm_nonpublic> const {')]
        self.assertEqual(set(table.split('{')[1].strip(' }').split(', ')),{
            '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
            '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16',
            '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4'})
        self.assertEqual([s for s in lines if 'vio1' in s or ' out ' in s],[
            'block out quick on vio1 inet from any to 10.137.2.0/30 label "netvm-wan-deny"',
            'block out quick on vio1 inet from any to <netvm_nonpublic> label "netvm-private-deny"',
            'pass out quick on vio1 inet proto { tcp, udp } from 10.137.2.2 to 9.9.9.9 port 53 keep state label "netvm-dns"',
            'pass out quick on vio1 inet proto tcp from 10.137.2.2 to any port != 53 flags S/SA keep state label "netvm-external"'])
        self.assertEqual([s for s in lines if s.startswith('pass in ')],
                         [s for s in template.render(self.settings).splitlines() if s.startswith('pass in ')])

    def test_build_with_base_tools_on_noexec_staging(self):
        body = (ROLE/'files/build.sh').read_text()
        subprocess.run(['/bin/sh','-n'],input=body,text=True,check=True)
        steps = ('sha256 -q 3proxy.tar.gz','@SOURCE@',
                 'tar -xzf','make -f Makefile.inc','test -s 3proxy-@VERSION@/bin/3proxy','mv ')
        offsets = [body.index(step) for step in steps]
        self.assertEqual(offsets,sorted(offsets))
        for forbidden in ('test -x','gmake','make install','WITH_HTTPSRV','WITH_TRANSPARENT'):
            self.assertNotIn(forbidden,body)

    def test_shared_auth_and_acl_with_private_staging(self):
        staged, = [t for t in self.tasks if '3proxy.cfg.j2' in t.get('ansible.builtin.template',{}).get('src','')]
        self.assertTrue(staged['no_log'])
        self.assertFalse(staged['diff'])
        self.assertEqual(staged['ansible.builtin.template']['src'],'3proxy.cfg.j2')
        self.assertEqual(staged['ansible.builtin.template']['mode'],'0600')
        self.assertTrue(any(t.get('when')=='netvm_socks_user is not defined' and
                            'iponly' in t['ansible.builtin.raw'] for t in self.tasks))
        cfg = self.jinja.from_string((ANSIBLE.parent/'services/socks/3proxy.cfg.j2').read_text())
        for credentials,mode,user in (({},'iponly','*'),
                (dict(netvm_socks_user='demo',netvm_socks_password='a"b'),'strong','demo')):
            content = cfg.render(self.settings,**credentials)
            self.assertIn('auth '+mode,content)
            allow = content.index(f'allow {user} 10.137.0.2 * * CONNECT')
            for entry in self.settings['netvm_socks_deny']:
                self.assertLess(content.index(f'deny * * {entry} * CONNECT'),allow)
            self.assertIn(f'-p{PORT} -i{IP} -e10.137.1.2',content)
            self.assertNotIn('dnspr',content)


class Activation(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        stage = root/'stage'
        stage.mkdir()
        self.enterContext(chdir(stage))
        self.enterContext(patch.object(worker,'__file__',str(stage/'activate.py')))
        for name in ('PF','RC','CONFIG','BINARY','LOCAL','LOCK'):
            self.enterContext(patch.object(worker,name,root/getattr(worker,name).name))
        self.enterContext(patch.dict(os.environ,SSH_CONNECTION=f'10.137.0.2 49800 {IP} 22'))
        self.enterContext(patch.object(os,'umask'))
        self.enterContext(patch.object(os,'sync'))
        self.enterContext(patch.object(os,'fchown'))
        self.enterContext(patch.object(worker,'service_group',return_value=1200))
        lstat = Path.lstat
        def fake_owner(path):
            st = lstat(path)
            return SimpleNamespace(st_mode=st.st_mode,st_gid=0,st_uid=0,st_nlink=st.st_nlink)
        self.enterContext(patch.object(Path,'lstat',fake_owner))
        self.enterContext(patch.object(subprocess,'run',side_effect=AssertionError('real command')))
        self.launch = self.enterContext(patch.object(subprocess,'Popen'))
        self.enterContext(patch.object(worker.time,'sleep'))
        self.commands = self.enterContext(patch.object(worker,'run',side_effect=self.simulate))
        self.running = False
        self.channel = None
        self.bound = f'{IP}:{PORT}'
        self.listening = True
        self.active_rules = 'netvm-ssh netvm-socks'
        worker.PF.write_text('old rules')
        worker.LOCAL.write_text('old startup')
        Path('channel').write_text('49800')
        for target in (worker.RC,worker.CONFIG,worker.BINARY,worker.PF):
            Path(target.name).write_text('new '+target.name)

    def simulate(self,*args,**kwargs):
        text = ''
        if args[0]=='netstat':
            text = f'tcp 0 0 {IP}.22 10.137.0.2.{self.channel} ESTABLISHED'
            if self.listening:
                text += f'\ntcp 0 0 {IP}.{PORT} *.* LISTEN'
        elif args[0]=='pfctl':
            self.assertIn(args[1],('-si','-sr','-nf','-f'))
            text = 'Status: Enabled' if args[1]=='-si' else self.active_rules
        elif args[0]=='fstat':
            text = f'_netvmproxy 3proxy 123 3* internet stream tcp 0x1234 {self.bound}'
        elif args[0]=='rcctl':
            if args[-2]=='start':
                self.running = True
            elif args[-2]=='stop':
                self.running = False
            elif args[1]=='enable':
                worker.LOCAL.write_text('enabled')
            else:
                self.assertEqual(args[-2],'check')
                return SimpleNamespace(returncode=0 if self.running else 1)
        else:
            self.fail('unexpected command')
        return SimpleNamespace(stdout=text,returncode=0)

    def test_closed_channel_required_before_trial(self):
        self.channel = '49800'
        with patch.object(worker.time,'monotonic',side_effect=[0,12]), self.assertRaisesRegex(RuntimeError,'still active'):
            worker.activate(IP,PORT)
        self.assertFalse(any(c.args[:2]==('pfctl','-f') for c in self.commands.call_args_list))

    def test_detached_worker_and_new_ssh_required(self):
        Path('channel').unlink()
        self.channel = '49800'
        worker.main('prepare',IP,PORT)
        self.assertTrue(self.launch.call_args.kwargs['start_new_session'])
        self.assertEqual(self.launch.call_args.kwargs['stdin'],subprocess.DEVNULL)
        Path('ready').touch()
        with self.assertRaisesRegex(RuntimeError,'fresh SSH'):
            worker.main('confirm',IP,PORT)
        self.assertFalse(Path('confirmed').exists())
        self.channel = '49801'
        os.environ['SSH_CONNECTION'] = f'10.137.0.2 {self.channel} {IP} 22'
        Path('committed').touch()
        worker.main('confirm',IP,PORT)
        self.assertTrue(Path('confirmed').exists())

    def test_missing_ssh_reverts_pf_before_touching_the_service(self):
        with patch.object(worker.time,'monotonic',side_effect=[0,0,50]), self.assertRaisesRegex(RuntimeError,'confirmed'):
            worker.main('worker',IP,PORT)
        self.assertTrue(Path('failed').exists())
        self.commands.assert_any_call('pfctl','-f','old-pf.conf')
        self.assertFalse(any(c.args[0]=='rcctl' for c in self.commands.call_args_list))
        self.assertEqual(worker.PF.read_text(),'old rules')

    def test_verified_commit(self):
        Path('confirmed').touch()
        worker.activate(IP,PORT)
        self.assertTrue(Path('committed').exists())
        self.assertTrue(self.running)
        self.assertEqual(worker.PF.read_text(),'new pf.conf')
        self.assertEqual(worker.CONFIG.stat().st_mode & 0o777,0o640)
        self.assertEqual(Path('old-pf.conf').read_text(),'old rules')

    def test_parallel_missing_isolation_reverts_before_start(self):
        Path('pf.conf').write_text('table <netvm_nonpublic> const { 10.0.0.0/8 }')
        with self.assertRaisesRegex(RuntimeError,'parallel PF'):
            worker.activate(IP,PORT)
        self.commands.assert_any_call('pfctl','-f','old-pf.conf')
        self.assertFalse(Path('ready').exists())
        self.assertFalse(self.running)

    def test_parallel_requires_denies_before_external_allow(self):
        template = Environment(undefined=StrictUndefined).from_string((ROLE/'templates/pf.conf.j2').read_text())
        self.active_rules = template.render(netvm_parallel=True,lan_ip=IP,wan_ip='10.137.2.2',
                                            socks_port=PORT,upstream_dns='9.9.9.9')
        Path('pf.conf').write_text(self.active_rules)
        worker.rules_active()
        self.active_rules = self.active_rules.replace('netvm-wan-deny','netvm-temp').replace(
            'netvm-external','netvm-wan-deny').replace('netvm-temp','netvm-external')
        with self.assertRaisesRegex(RuntimeError,'parallel PF'):
            worker.rules_active()

    def test_listener_requires_local_endpoint_without_extra_binding(self):
        self.running = True
        worker.RC.write_text('# Managed by NetVM.')
        self.bound = f'10.137.1.2:40000 --> {IP}:{PORT}'
        with self.assertRaisesRegex(RuntimeError,'listener'):
            worker.listener(IP,PORT)
        self.bound = f'{IP}:{PORT}\n_netvmproxy 3proxy 123 4* internet stream tcp 0x1234 *:1080'
        with self.assertRaisesRegex(RuntimeError,'listener'):
            worker.listener(IP,PORT)
        self.bound = f'{IP}:{PORT}'
        self.listening = False
        with self.assertRaisesRegex(RuntimeError,'listener'):
            worker.listener(IP,PORT)

    def test_wrong_listener_restores_previous_service_and_rules(self):
        self.running = True
        self.bound = '*:'+PORT
        worker.RC.write_text('# Managed by NetVM.')
        worker.CONFIG.write_text('old config')
        worker.BINARY.write_text('old executable')
        Path('confirmed').touch()
        with self.assertRaisesRegex(RuntimeError,'listener'):
            worker.activate(IP,PORT)
        self.commands.assert_any_call('pfctl','-f','old-pf.conf')
        self.assertEqual(worker.LOCAL.read_text(),'old startup')
        self.assertEqual(worker.CONFIG.read_text(),'old config')
        self.assertEqual(worker.BINARY.read_text(),'old executable')
        self.assertTrue(self.running)
        self.assertFalse(Path('committed').exists())
