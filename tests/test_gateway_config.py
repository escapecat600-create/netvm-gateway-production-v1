"""Offline v1 inventory binding and detached PF handoff. No services or SSH."""
import os
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import ssh_access as access
import endpoint
import gateway_service

ROLE = ROOT/'ansible/roles/freebsd_gateway'


class Inventory(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.base/'checkout'
        shutil.copytree(ROOT/'ansible',self.source/'ansible')
        (self.source/'socks-blocklist.txt').write_text('example.test\n')
        shutil.copyfile(ROOT/'PROJECT_MANIFEST.yaml',self.source/'PROJECT_MANIFEST.yaml')
        self.enterContext(patch.object(access,'ROOT',self.source))
        self.enterContext(patch.object(access,'identity',side_effect=lambda name:name))
        self.src = self.source/'ansible/inventory.yml'
        self.ep = endpoint.Endpoint('10.137.0.44',19457)
        settings = self.source/endpoint.PROFILE
        settings.parent.mkdir()
        settings.write_text(json.dumps(self.ep.variables()))
        settings.chmod(0o600)
        data = yaml.safe_load(self.src.read_text())
        data['all']['hosts']['sys-firewall'].update(ansible_host=self.ep.ip,lan_ip=self.ep.ip,
                                                    socks_port=self.ep.port)
        self.src.write_text(yaml.safe_dump(data))
        self.config = self.base/'ssh.conf'
        self.config.touch()
        self.inventory = access.inventory_v1()
        self.enterContext(patch.object(access.socks_auth,'ROOT',self.source))
        self.enterContext(patch.object(access.socks_auth,'location',return_value=self.base/'auth'/'data.json'))

    def apply(self):
        access.playbook(self.config,self.inventory,'sys-firewall','sys-net',self.ep)

    def test_strict_inventory(self):
        data = self.inventory['all']
        for field,value in (('allow_direct_dns',True), ('allow_direct_dns',0), ('socks_port',41080),
                            ('lan_ip','10.137.0.10'),('ansible_host','10.137.0.10'),
                            ('socks_port',float(self.ep.port)), ('wan_ip','10.137.1.3'), ('upstream_dns','192.0.2.1'),
                            ('ansible_connection','local')):
            with self.subTest(field=field,value=value), patch.dict(data['hosts']['sys-firewall'],{field:value}):
                self.src.write_text(yaml.safe_dump(self.inventory))
                with self.assertRaises(ValueError):
                    access.inventory_v1()
        for section,k,v in [('vars','ansible_user','someone'), ('hosts','other',{})]:
            with patch.dict(data[section],{k:v}):
                self.src.write_text(yaml.safe_dump(self.inventory))
                with self.assertRaises(ValueError):
                    access.inventory_v1()

    def test_both_invocations_use_one_private_snapshot(self):
        paths=[]
        def record(cmd, *, cwd, env, check):
            self.assertTrue(check)
            self.assertEqual(cmd[0],'ansible-playbook')
            self.assertEqual('--syntax-check' in cmd,not paths)
            path=Path(cmd[cmd.index('-i')+1])
            self.assertEqual(path,cwd/'inventory.yml')
            self.assertTrue(path.is_absolute())
            self.assertEqual(path.stat().st_mode & 0o077,0)
            self.assertEqual(cwd.stat().st_mode & 0o077,0)
            self.assertEqual((cwd/'roles/freebsd_gateway/files/socks_log_dir.sh').read_bytes(),
                             (ROOT/'scripts/socks_log_dir.sh').read_bytes())
            snapshot = yaml.safe_load(path.read_text())
            self.assertEqual(snapshot['all']['hosts']['sys-firewall'].pop('netvm_socks_deny'),['example.test'])
            self.assertEqual(snapshot,self.inventory)
            self.assertNotIn('ANSIBLE_INVENTORY',env)
            self.assertNotIn('ANSIBLE_SSH_COMMON_ARGS',env)
            self.assertEqual(env['ANSIBLE_CONFIG'],str(cwd/'ansible.cfg'))
            self.assertEqual(env['ANSIBLE_HOST_KEY_CHECKING'],'True')
            self.assertIn('-F '+str(self.config),env['ANSIBLE_SSH_ARGS'])
            self.assertIn('ControlMaster=no',env['ANSIBLE_SSH_ARGS'])
            self.assertIn('ControlPath=none',env['ANSIBLE_SSH_ARGS'])
            self.assertIn('ControlPersist=no',env['ANSIBLE_SSH_ARGS'])
            self.assertEqual(env['SSH_AUTH_SOCK'],'tested')
            self.assertNotEqual(path,self.src)
            paths.append(path)
            self.src.write_text('broken')
            (self.src.parent/'ansible.cfg').write_text('broken')
            self.assertNotEqual((cwd/'ansible.cfg').read_text(),'broken')
        hostile=dict(ANSIBLE_INVENTORY='other',ANSIBLE_CONFIG='unrelated',ANSIBLE_SSH_COMMON_ARGS='other',
                     SSH_AUTH_SOCK='tested')
        with patch.dict(os.environ,hostile),patch.object(subprocess,'run',side_effect=record):
            self.apply()
        self.assertEqual(len(paths),2)
        self.assertEqual(paths[0],paths[1])

    def test_password_only_in_private_file_until_success(self):
        auth = {'user':'alice', 'password':'sample:"@ SECRET'}
        path = self.base/'auth'/'data.json'
        def record(cmd, *, cwd, env, check):
            self.assertFalse(path.exists())
            extra = Path(cmd[cmd.index('--extra-vars')+1].removeprefix('@'))
            self.assertNotIn(auth['password'],repr(cmd)+repr(env))
            self.assertNotIn('SECRET',(cwd/'inventory.yml').read_text())
            self.assertEqual(extra.stat().st_mode & 0o777, 0o400)
            self.assertEqual(json.loads(extra.read_text()),{'netvm_socks_'+k:v for k,v in auth.items()})
        with patch.object(access.subprocess,'run',side_effect=record) as runner:
            access.playbook(self.config,self.inventory,'sys-firewall','sys-net',self.ep,auth)
            self.assertEqual(runner.call_count,2)
        self.assertEqual(json.loads(path.read_text()),dict(auth,uri=self.ep.uri))

    def test_credential_drift_before_apply(self):
        def change(cmd, **kwargs):
            path = Path(cmd[cmd.index('--extra-vars')+1].removeprefix('@'))
            path.chmod(0o600)
            path.write_text('{}')
        with patch.object(access.subprocess,'run',side_effect=change) as runner:
            with self.assertRaises(ValueError):
                access.playbook(self.config,self.inventory,'sys-firewall','sys-net',self.ep,dict(user='bob',password='test'))
            self.assertEqual(runner.call_count,1)

    def test_snapshot_drift_aborts_before_apply(self):
        def change(cmd, *, cwd, **kw):
            path=cwd/'roles/freebsd_gateway/files/activate-pf.sh'
            path.chmod(0o600)
            path.write_text('changed')
        with patch.object(subprocess,'run',side_effect=change) as run:
            with self.assertRaisesRegex(ValueError,'снимок'):
                self.apply()
            self.assertEqual(run.call_count,1)


class PackageSetup(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(ROOT/'ansible',self.work/'ansible')
        files = gateway_service.snapshot(self.work,'socks',os_id='freebsd')
        tasks = yaml.safe_load(files['roles/freebsd_gateway/tasks/main.yml'])
        self.backup, = [t['raw'] for t in tasks if t.get('register')=='netvm_backup']
        self.idle, = [t['raw'] for t in tasks if 'pgrep -x' in t.get('raw','')]
        self.assertLess([t.get('raw') for t in tasks].index(self.idle),
                        [t.get('raw') for t in tasks].index(self.backup))
        packages = [t for t in tasks if 'pkg ' in t.get('raw','') and 'pgrep' not in t['raw']]
        self.assertEqual(len({t['name'] for t in packages}),3)
        self.bootstrap,self.python,self.proxy = [t['raw'] for t in packages]
        pkg = gateway_service.PROFILE['freebsd_pkg']
        self.proxy = (self.proxy.replace('{{ netvm_backup.stdout | trim | quote }}','.')
                      .replace('/usr/local/bin/3proxy','./3proxy'))
        self.proxy = f'''
fetch() {{
    test "$3" = '{pkg["url"]}'
    echo fetch >> calls
    : >3proxy.pkg
}}
sha256() {{
    case "$mode:$2" in
        bad_archive:3proxy.pkg|bad_binary:./3proxy) echo changed ;;
        *:3proxy.pkg) echo {pkg["sha256"]} ;;
        *:./3proxy) echo {pkg["binary_sha256"]} ;;
        *) return 1 ;;
    esac
}}
''' + self.proxy
        for cmd in ('env','chmod','mktemp','cp','cmp','rm'):
            (self.work/cmd).symlink_to(shutil.which(cmd))
        stub = self.work/'pkg'
        stub.write_text('''#!/bin/sh
set -eu
echo "$*" >> calls
case "$*" in
    -N) test -f ready ;;
    bootstrap)
        test "$ASSUME_ALWAYS_YES" = yes
        if [ "$mode" = failed ]; then exit 23; fi
        if [ "$mode" = normal ]; then : > ready; fi ;;
    "install -y python3"|"add ./3proxy.pkg")
        if [ "$mode" = failed ]; then exit 23; fi
        if [ "$mode" = missing ]; then exit 0; fi
        command=${3:-3proxy}
        printf '%s\\n' '#!/bin/sh' 'test "$1" = --version' > "$command"
        chmod +x "$command" ;;
    "info -e 3proxy") test -x 3proxy ;;
    "query %o:%v 3proxy")
        if [ "$mode" = mismatch ]; then echo net/3proxy:0.9.4; else echo net/3proxy:0.9.5_2; fi ;;
    *) exit 99 ;;
esac
''')
        stub.chmod(0o700)

    def invoke(self,script,mode='normal'):
        script = script.replace('{{ ansible_python_interpreter | quote }}','./python3')
        return subprocess.run(['/bin/sh','-c',script],cwd=self.work,timeout=3,text=True,
                              capture_output=True,env={'PATH':str(self.work),'mode':mode})

    def test_active_or_unreadable_package_process_blocks_resume(self):
        stub = 'pgrep() { case "$2" in "$mode") return 0;; esac; return 1; }\n'
        self.assertEqual(self.invoke(stub+self.idle).returncode,0)
        for process in ('pkg','pkg-static'):
            self.assertEqual(self.invoke(stub+self.idle,process).returncode,1)
        self.assertEqual(self.invoke('pgrep() { return 3; }\n'+self.idle).returncode,3)

    def test_packages_resume_without_reinstallation(self):
        for _ in range(2):
            for step in (self.bootstrap,self.python,self.proxy):
                result = self.invoke(step)
                self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual((self.work/'calls').read_text().splitlines(),
                         ['-N','bootstrap','-N','install -y python3','info -e 3proxy','fetch',
                          'add ./3proxy.pkg','query %o:%v 3proxy','-N','info -e 3proxy','query %o:%v 3proxy'])

    def test_pinned_package_cache_and_mismatch(self):
        (self.work/'3proxy.pkg').touch()
        self.assertNotEqual(self.invoke(self.proxy,'bad_archive').returncode,0)
        self.assertFalse((self.work/'3proxy').exists())
        self.assertEqual(self.invoke(self.proxy).returncode,0)
        self.assertFalse((self.work/'3proxy.pkg').exists())
        self.assertNotEqual(self.invoke(self.proxy,'mismatch').returncode,0)
        self.assertNotEqual(self.invoke(self.proxy,'bad_binary').returncode,0)
        calls = (self.work/'calls').read_text().splitlines()
        self.assertNotIn('fetch',calls)
        self.assertEqual(calls.count('add ./3proxy.pkg'),1)

    def test_failed_or_incomplete_installation_stops(self):
        for step in (self.bootstrap,self.python,self.proxy):
            with self.subTest(step=step):
                self.assertNotEqual(self.invoke(step,'missing').returncode,0)
                self.assertEqual(self.invoke(step,'failed').returncode,23)

    def test_backup_comparison_precedes_success(self):
        script = self.backup.replace('/var/backups/','./').replace('/usr/local/etc/','./').replace('/etc/','./')
        (self.work/'fstab').write_text('fixture')
        result = self.invoke(script)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual((self.work/result.stdout.strip()/'fstab').read_text(),'fixture')
        bad = self.invoke('cp() { echo damaged > "$3/${2##*/}"; }\n'+script)
        self.assertNotEqual(bad.returncode,0)


class FirewallHandoff(unittest.TestCase):
    def setUp(self):
        self.work=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.script=self.work/'activate-pf.sh'
        self.rules=self.work/'pf.conf'
        self.rules.write_text('fixture')
        # Substitute every system operation and path before execution.
        script=(ROLE/'files/activate-pf.sh').read_text()
        script=script.replace('/etc/pf.conf',str(self.rules)).replace('/var/run/',str(self.work)+'/')
        script=script.replace('pfctl','filter_stub').replace('sockstat','sockets_stub').replace('daemon ','detach_stub ')
        self.script.write_text(script)
        for cmd in ('awk','grep','dirname','cp','cmp','touch'):
            (self.work/cmd).symlink_to(shutil.which(cmd))
        self.stub('sockets_stub','''if test -e broken; then exit 1; fi
if test -e open; then
    echo 'root sshd 123 4 tcp4 10.137.0.10:22 10.137.0.2:5555'
fi''')
        self.stub('filter_stub','''printf '%s\\n' "$1" >> calls
case "$1" in
    -si) if test -f enabled; then echo 'Status: Enabled'; else echo 'Status: Disabled'; fi ;;
    -e) if test -f fail; then exit 1; fi; touch enabled ;;
esac''')
        self.stub('detach_stub','echo "$@" > worker.args')
        self.stub('sleep','exit 124')
        (self.work/'open').touch()

    def stub(self,cmd,body):
        path=self.work/cmd
        path.write_text('#!/bin/sh\nset -eu\n'+body+'\n')
        path.chmod(0o700)

    def invoke(self,action,success=True):
        args=[action]
        if action=='worker':
            args+=['10.137.0.10:22','10.137.0.2:5555']
        result=subprocess.run(['/bin/sh',str(self.script),*args],capture_output=True,timeout=3,cwd=self.work,
                              env=dict(PATH=str(self.work),SSH_CONNECTION='10.137.0.2 5555 10.137.0.10 22'))
        self.assertEqual(result.returncode==0,success,result.stderr)

    def test_only_active_after_close_and_verification(self):
        self.invoke('prepare')
        self.assertIn('timeout -k 1 10 ',(self.work/'worker.args').read_text())
        self.invoke('worker',False)
        self.assertEqual((self.work/'calls').read_text().split(),['-nf'])
        self.invoke('verify',False)
        (self.work/'open').unlink()
        self.invoke('worker')
        self.invoke('verify')
        self.rules.write_text('other rules')
        self.invoke('verify',False)
        self.assertEqual((self.work/'calls').read_text().split(),['-nf','-f','-si','-e','-si','-si'])

    def test_enabled_repeat_does_not_disable_or_reenable(self):
        (self.work/'enabled').touch()
        self.invoke('prepare')
        (self.work/'open').unlink()
        self.invoke('worker')
        self.invoke('verify')
        self.assertEqual((self.work/'calls').read_text().split(),['-nf','-f','-si','-si','-si'])

    def test_worker_failure_has_no_receipt(self):
        self.invoke('prepare')
        (self.work/'open').unlink()
        (self.work/'broken').touch()
        self.invoke('worker',False)
        (self.work/'broken').unlink()
        (self.work/'fail').touch()
        self.invoke('worker',False)
        self.invoke('verify',False)
        self.assertFalse((self.work/'activated').exists())

    def test_first_activation_requires_identifiable_session(self):
        (self.work/'open').unlink()
        self.invoke('prepare',False)
        self.assertFalse((self.work/'worker.args').exists())

    def test_proxy_follows_confirmation(self):
        tasks=yaml.safe_load((ROLE/'tasks/main.yml').read_text())
        activate,verify=[i for i,t in enumerate(tasks) if 'activate-pf.sh' in t.get('command','')]
        pause,=[i for i,t in enumerate(tasks) if 'pause' in t]
        start,=[i for i,t in enumerate(tasks) if 'service 3proxy' in t.get('raw','')]
        self.assertTrue(activate < pause < verify < start)
        self.assertGreater(tasks[pause]['pause']['seconds'],11)
        self.assertNotIn('ignore_errors',tasks[verify])
        self.assertLess(tasks[start]['raw'].index('pfctl -si'),tasks[start]['raw'].index('service 3proxy'))
