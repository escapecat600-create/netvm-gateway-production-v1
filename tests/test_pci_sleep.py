"""Exercise the sleep interlock without calling systemd, libvirt or the real controller."""
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import pci_sleep as guard

UID = '12345678-1234-1234-1234-123456789abc'
BDF = '0000:03:00.2'


class Inhibitor(unittest.TestCase):
    def setUp(self):
        self.unit = self.enterContext(patch.object(subprocess,'run'))
        self.query = self.enterContext(patch.object(subprocess,'check_output',side_effect=self.bus))
        self.enterContext(patch.object(guard.time,'sleep'))
        self.preparing = False
        self.mode = 'block'
        self.who = None
        self.uid = 0
        self.what = guard.WHAT

    def bus(self, cmd, **kwargs):
        self.assertEqual(cmd[0],'busctl')
        if cmd[-1]=='PreparingForSleep':
            return json.dumps({'data':self.preparing})
        self.assertEqual(cmd[-1],'ListInhibitors')
        who = self.who or next(x[6:] for x in self.unit.call_args.args[0] if x.startswith('--who='))
        return json.dumps({'data':[[[self.what,who,'why',self.mode,self.uid,123]]]})

    def test_acquire_before_handoff_and_reuse_when_running(self):
        guard.ensure(UID,BDF)
        cmd = self.unit.call_args.args[0]
        self.assertIn('--property=Restart=on-failure',cmd)
        self.assertIn('--what='+guard.WHAT,cmd)
        self.assertEqual(cmd[-2:],[UID,BDF])
        compile(cmd[-3],'<monitor>','exec')
        guard.ensure(UID,BDF,running=True)
        self.unit.assert_called_once()

    def test_wrong_owner_mode_scope_or_instance_never_counts(self):
        for key,value in [('uid',1000),('mode','delay'),('what','sleep'),('who','foreign')]:
            with patch.object(self,key,value), self.assertRaisesRegex(ValueError,'запрет сна'):
                guard.ensure(UID,BDF)

    def test_sleep_race(self):
        self.preparing = True
        with self.assertRaisesRegex(ValueError,'переходит'):
            guard.ensure(UID,BDF)
        with self.assertRaisesRegex(ValueError,'переходит'):
            guard.ensure(UID,BDF,running=True)

    def test_missing_logind_cannot_be_ignored(self):
        self.query.side_effect = subprocess.TimeoutExpired('busctl',6)
        with self.assertRaises(subprocess.TimeoutExpired):
            guard.ensure(UID,BDF)

    def test_check_only_rejects_lost_guard_wrong_controller_and_sleep_race(self):
        guard.ensure(UID,BDF)
        guard.verify(UID,BDF)
        with self.assertRaisesRegex(ValueError,'запрет сна'):
            guard.verify(UID,'0000:01:00.1')
        self.preparing = True
        with self.assertRaisesRegex(ValueError,'переходит'):
            guard.verify(UID,BDF)
        self.query.side_effect = lambda *a,**kw: json.dumps({'data':[[]]})
        with self.assertRaisesRegex(ValueError,'запрет сна'):
            guard.verify(UID,BDF)
        self.unit.assert_called_once()

    def test_systemd_helper_keeps_fd_on_uncertain_reply_and_restarts_on_proven_loss(self):
        guard.ensure(UID,BDF)
        program = self.unit.call_args.args[0][-3]
        # Execute the exact code sent to systemd, with all host access stubbed.
        with patch.object(sys,'argv',['-c',UID,BDF]), patch.object(Path,'resolve',side_effect=FileNotFoundError), \
             patch('builtins.print'), self.assertRaises(SystemExit) as exc:
            self.query.side_effect = [subprocess.TimeoutExpired('busctl',6),
                                      self.bus(['busctl','ListInhibitors']),json.dumps({'data':[[]]})]
            self.query.reset_mock()
            exec(compile(program,'<monitor>','exec'),{})
        self.assertEqual(self.query.call_count,3)
        self.assertEqual(exc.exception.code,1)

    def test_monitor_releases_without_restart_only_after_driver_and_guest_return(self):
        with patch.object(guard,'released',side_effect=[False,True]) as done, \
             patch.object(guard,'held',return_value=True) as held:
            self.assertEqual(guard.monitor('owner',UID,BDF),0)
        held.assert_called_once_with('owner')
        self.assertEqual(done.call_count,2)

    def test_bad_identity_prevents_service_creation(self):
        with self.assertRaises(ValueError):
            guard.ensure(UID,'invalid')
        self.unit.assert_not_called()


class Release(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lock = root/'sys-net.lock'
        self.lock.touch()
        self.status = self.enterContext(patch.object(subprocess,'check_output',return_value='shut off'))
        self.link = root/BDF/'driver'
        self.link.parent.mkdir()
        (root/'xhci_hcd').mkdir()
        (root/'vfio-pci').mkdir()
        self.link.symlink_to(root/'xhci_hcd')
        self.root = root
        open_path = Path.open
        resolve = Path.resolve
        self.enterContext(patch.object(Path,'open',lambda path,*a,**kw:
            open_path(self.lock if path.name=='sys-net.lock' else path,*a,**kw)))
        self.enterContext(patch.object(Path,'resolve',lambda path,*a,**kw:
            resolve(self.link if path.name=='driver' else path,*a,**kw)))

    def test_terminal_gone_but_guest_running_or_unknown(self):
        for state in ('running','paused','in shutdown',''):
            self.status.return_value = state
            self.assertFalse(guard.released(UID,BDF))
        self.status.side_effect = subprocess.TimeoutExpired('virsh',8)
        self.assertFalse(guard.released(UID,BDF))

    def test_no_release_in_transfer_window_or_when_device_missing(self):
        with self.lock.open() as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            self.assertFalse(guard.released(UID,BDF))
        self.status.reset_mock()
        self.link.unlink()
        self.assertFalse(guard.released(UID,BDF))
        self.link.symlink_to(self.root/'vfio-pci')
        self.assertFalse(guard.released(UID,BDF))
        self.status.assert_not_called()

    def test_recheck_driver_after_domain_query(self):
        def change(*args, **kwargs):
            self.link.unlink()
            return 'shut off'
        self.status.side_effect = change
        self.assertFalse(guard.released(UID,BDF))

    def test_return_requires_both_driver_and_power_off(self):
        self.assertTrue(guard.released(UID,BDF))
        self.assertEqual(self.status.call_args.args[0][-2:],['domstate',UID])
