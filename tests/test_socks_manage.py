"""One update path for every SOCKS role. No access to live guests."""
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import socks_manage as m
from socks_inventory import State

EP = m.socks_log.endpoint.Endpoint('10.137.0.45',40101)
FW = m.socks_log.Source('sys-firewall','freebsd','socks',EP)
OLD = State('15.1-RELEASE-p2','0.9.5_2','legacy',True)
NEW = OLD._replace(configuration='current')


class Manage(unittest.TestCase):
    def setUp(self):
        self.out = self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(patch.object(m.firewall_os,'current',return_value='freebsd'))

    def test_artifacts_match_deployment_and_check_is_not_apply(self):
        data = m.bundle()
        with tarfile.open(fileobj=BytesIO(data)) as tar:
            self.assertEqual(set(tar.getnames()),{'logging.conf','socks_log_upgrade.sh','socks_log_dir.sh','socks_listener.sh'})
            self.assertEqual(tar.extractfile('socks_listener.sh').read(),m.socks_inventory.listener_script())
            block = tar.extractfile('logging.conf').read()
            self.assertEqual(block,m.socks_inventory.logging_block())
            self.assertNotIn(b'users ',block)
            self.assertNotIn(b'%U',block)
            self.assertNotIn(b'%T',block)
        def local(ssh,command,source,limit,timeout):
            subprocess.run(['sh','-n','-c',command],check=True)
            self.assertIn('--check',command)
            self.assertEqual(source,data)
            return 0,b'/root/netvm-logging.1234567890\nREADY\n'
        with patch.object(m.socks_history,'remote',side_effect=local):
            self.assertEqual(m.upgrade([],FW,data,False),'READY')
        for rc,reply in [(1,b'ROLLED_BACK'),(0,b'READY'),(0,b'APPLIED\nsecret')]:
            with patch.object(m.socks_history,'remote',return_value=(rc,b'/root/netvm-logging.1234567890\n'+reply+b'\n')):
                with self.assertRaises(ValueError):
                    m.upgrade([],FW,data,True)
        self.assertNotIn('secret',self.out.getvalue())

    def test_plan_is_offline_and_includes_every_role(self):
        with patch.object(m.socks_log,'connection') as ssh:
            m.run(m.options(['status','--all','--plan']))
            ssh.assert_not_called()
        for role in ['primary','gateway-1','gateway-2']:
            self.assertIn(role,self.out.getvalue())

    def ready(self):
        for module,method in ((m.development,'development'),(m.service_state,'setup_lock'),
                              (m.socks_log,'viewer_lock'),(m.socks_log,'connection')):
            self.enterContext(patch.object(module,method,return_value=nullcontext([])))
        self.enterContext(patch.object(m.os,'geteuid',return_value=1000))
        self.resolve = self.enterContext(patch.object(m.socks_log,'resolve',return_value=FW))
        self.inspect = self.enterContext(patch.object(m.socks_inventory,'inspect'))
        self.upgrade = self.enterContext(patch.object(m,'upgrade',return_value='READY'))
        self.verify = self.enterContext(patch.object(m,'verify'))

    def test_entire_batch_checked_before_change(self):
        self.ready()
        systems = m.selected(m.options(['status','--all']))
        self.resolve.side_effect = lambda opt: FW._replace(node=opt.node,os=systems[opt.node])
        self.inspect.side_effect = [OLD,State('8.0','1.0.6','drift',True),State('11.1','1.0.6','legacy',True)]
        with self.assertRaises(ValueError):
            m.run(m.options(['logging','--all','--apply']))
        self.assertEqual(self.inspect.call_count,3)
        self.assertEqual([call.args[-1] for call in self.upgrade.call_args_list],[False,False])
        self.verify.assert_not_called()

    def test_repeat_does_not_restart_an_up_to_date_service(self):
        self.ready()
        self.inspect.side_effect = [OLD,OLD,NEW,NEW,NEW]
        self.upgrade.side_effect = ['READY','APPLIED','UNCHANGED']
        for _ in range(2):
            m.run(m.options(['logging','--node','primary','--apply']))
        self.assertEqual([call.args[-1] for call in self.upgrade.call_args_list],[False,True,False])
        self.assertEqual(self.verify.call_count,2)

    def test_old_log_event_is_not_proof_of_new_exchange(self):
        record = dict(action='CONNECT',port=443,result=0,client='10.137.0.2',ts=1)
        with patch.object(m.socks_history,'read',return_value=[record]) as read, \
                patch.object(m.transition,'probe'),patch.object(m.time,'sleep'):
            with self.assertRaises(ValueError):
                m.verify([],FW)
            read.side_effect = [[record],[record,dict(record,ts=2)]]
            m.verify([],FW)
