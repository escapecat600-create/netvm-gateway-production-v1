from pathlib import Path
import re
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import yaml
from jinja2 import Environment, StrictUndefined

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import test_proxy as lab


class ProxyLab(unittest.TestCase):
    def test_strong_policy(self):
        values = dict(lab.inventory(),netvm_socks_user='web.client-1',netvm_socks_password=' spaces:$"\\@#')
        lines = lab.config(values=values).splitlines()
        self.assertIn('users "web.client-1:CL: spaces:$""\\@#"',lines)
        self.assertEqual([x for x in lines if x.startswith('auth ')],['auth strong'])
        self.assertEqual([x for x in lines if x.startswith('allow ')],
                         ['allow web.client-1 10.137.0.2 * * CONNECT'])
        self.assertLess(lines.index('deny *'),lines.index(
            f"socks -u2 -p{values['socks_port']} -i{values['lan_ip']} -e10.137.1.2"))

    def test_validation_precedes_changes(self):
        tasks = yaml.safe_load((ROOT/'ansible/roles/freebsd_gateway/tasks/main.yml').read_text())
        env = Environment(undefined=StrictUndefined)
        env.tests['match'] = lambda value, pattern: bool(re.match(pattern,value))
        checks = [env.compile_expression(expression) for expression in tasks[0]['assert']['that']]
        self.assertTrue(tasks[0]['no_log'])
        valid = dict(lab.inventory(),netvm_socks_user='client',netvm_socks_password='x' * 255)
        self.assertTrue(all(check(**valid) for check in checks))
        self.assertTrue(all(check(**lab.inventory()) for check in checks))
        for field,items in (('netvm_socks_user', ('*','a,b','user:CL:pass','a\n','x'*65,None)),
                            ('netvm_socks_password', ('','x\n','x\r','{{unsafe}}','x'*256,None))):
            for value in items:
                options = dict(valid)
                if value is None:
                    del options[field]
                else:
                    options[field]=value
                self.assertFalse(all(check(**options) for check in checks))
                with self.assertRaises(ValueError):
                    lab.config(values=options)
        task, = [t for t in tasks if t.get('template',{}).get('src')=='3proxy.cfg.j2']
        self.assertTrue(task['no_log'])
        self.assertFalse(task['diff'])
        self.assertEqual(task['template']['mode'],'0600')
        self.assertEqual(task['template']['owner'],'root')
        self.assertFalse(task['template']['backup'])
        service, = [t for t in tasks if 'service 3proxy ' in t.get('raw','')]
        self.assertTrue(service['no_log'])

    def test_cannot_silently_disable_existing_password(self):
        task, = [t for t in yaml.safe_load((ROOT/'ansible/roles/freebsd_gateway/tasks/main.yml').read_text())
                 if t.get('when')=='netvm_socks_user is not defined']
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path=work/'3proxy.cfg'
        script=task['raw'].replace('/usr/local/etc/3proxy.cfg',str(path))
        for content,expected in [(lab.config(),0),('auth strong\n',1),('auth none\n',1),
                                 ('users secret\nauth iponly\n',1),('',1)]:
            path.write_text(content)
            result = subprocess.run(['/bin/sh'],input=script,text=True,capture_output=True,timeout=3)
            self.assertEqual(result.returncode,expected)
            self.assertNotIn('secret',result.stdout+result.stderr)

    def test_proxy_policy(self):
        values = lab.inventory()
        lines = lab.config().splitlines()
        self.assertIn('auth iponly',lines)
        self.assertEqual([x for x in lines if x.startswith('allow ')],
                         ['allow * 10.137.0.2 * * CONNECT'])
        listener = f"socks -p{values['socks_port']} -i{values['lan_ip']} -e10.137.1.2"
        self.assertLess(lines.index('deny *'),lines.index(listener))
        self.assertNotIn('dnspr',lines)

    def test_guest_uses_second_clients_old_address(self):
        values = dict(lab.inventory(),lan_ip='10.137.0.3',ansible_host='10.137.0.3',socks_port=65535)
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(lab,'inventory',return_value=values), \
                patch.object(lab,'stage',return_value=['proxy.cfg']) as stage, \
                patch.object(lab,'prepare_guest') as seed:
            denied = lab.prepare(work)
        self.assertEqual(denied,'10.137.0.4')
        self.assertEqual((work/'endpoint').read_text(),'10.137.0.3 65535 10.137.0.4\n')
        self.assertIn('socks -p65535 -i10.137.0.3 -e10.137.1.2',stage.call_args.args[1])
        self.assertEqual([line for line in stage.call_args.args[1].splitlines() if line.startswith('log ')],
                         ['log /tmp/proxy.log'])
        self.assertIn('log /var/log/netvm-socks/socks.log H',(work/'auth.cfg').read_text())
        self.assertIn('endpoint',seed.call_args.args[2])
        self.assertEqual(seed.call_args.kwargs['values'], values)

    def test_isolated_vm(self):
        cmd = lab.vm.command(False)
        self.assertEqual(len([s for s in cmd if s.startswith('hubport,')]),2)
        self.assertFalse(any(s.startswith(('bridge,','tap,','user,')) for s in cmd))

    def test_task_shell_syntax(self):
        inventory=yaml.safe_load((ROOT/'ansible/inventory.yml').read_text())['all']
        values={**inventory['vars'],**inventory['hosts']['sys-firewall']}
        values['netvm_backup']={'stdout':'/var/backups/netvm.12345678'}
        env=Environment(undefined=StrictUndefined)
        env.filters['quote']=shlex.quote
        tasks=yaml.safe_load((ROOT/'ansible/roles/freebsd_gateway/tasks/main.yml').read_text())
        for task in tasks:
            if 'raw' in task:
                script=env.from_string(task['raw']).render(values)
                self.assertNotIn('|| true',script)
                subprocess.run(['/bin/sh','-n'],input=script,text=True,check=True)

    def test_require_udp_acl_evidence(self):
        lines = ['LAB_'+x for x in ('START','AUTH_REQUIRED','AUTH_WRONG','AUTH_OTHER','AUTH_SOURCE',
                                    'AUTH_CONNECT','AUTH_NUMERIC','AUTH_DENY_DOMAIN','AUTH_DENY_IP',
                                    'AUTH_DENY_RESOLVED','AUTH_DENY_CIDR','STARTED','CONNECT','BIND',
                                    'UDP_REPLY_0500','SOURCE','EXIT_0','DONE')]
        lines.extend(['LAB_LOG_00000 10.137.0.2 CONNECT lab.test:8088',
                      'LAB_LOG_00001 10.137.0.2 BIND lab.test:8088',
                      'LAB_LOG_00001 10.137.0.3 CONNECT lab.test:8088'])
        denial = 'LAB_LOG_00001 10.137.0.2 UDPMAP 0.0.0.0:0'
        lab.verify(lines+[denial], '10.137.0.3')
        for event in [s for s in lines if s.startswith('LAB_AUTH_')]:
            with self.assertRaises(ValueError):
                lab.verify([s for s in lines if s!=event]+[denial], '10.137.0.3')
        with self.assertRaises(ValueError):
            lab.verify(lines+[denial], '10.137.0.4')
        lab.verify([line.replace('10.137.0.3','10.137.0.4') for line in lines]+[denial], '10.137.0.4')
        for extra in ([], [denial,denial], [denial.replace('00001','00000')], [denial.replace('.2 ','.3 ')]):
            with self.assertRaises(ValueError):
                lab.verify(lines+extra, '10.137.0.3')
        with self.assertRaises(ValueError):
            lab.verify([x.replace('REPLY_0500','REPLY_05000500') for x in lines]+[denial], '10.137.0.3')
