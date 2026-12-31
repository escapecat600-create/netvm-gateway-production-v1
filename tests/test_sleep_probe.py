"""Exercise the temporary logind probe without host services or real sleeps."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import sleep_probe as probe


class SleepProbe(unittest.TestCase):
    def setUp(self):
        self.build = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(patch.object(probe.os, 'geteuid', return_value=1000))
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected command')))
        self.launch = self.enterContext(patch.object(subprocess, 'run'))
        self.guests = self.enterContext(patch.object(subprocess, 'check_output', return_value=''))
        self.awake = self.enterContext(patch.object(probe.pci_sleep, 'check_awake'))
        self.held = self.enterContext(patch.object(probe.pci_sleep, 'held',
             side_effect=lambda who: self.launch.call_count == 2 and self.now < 12))
        clock = self.enterContext(patch.object(probe, 'time'))
        self.now = 0
        clock.monotonic.side_effect = lambda: self.now
        clock.sleep.side_effect = self.advance

    def advance(self, seconds):
        self.now += seconds
        self.assertLess(self.now, 21, 'Probe did not stop polling')

    def report(self, status, events):
        path, = self.build.glob('sleep-probe-*/summary.json')
        self.assertEqual(path.parent.stat().st_mode & 0o077, 0)
        self.assertEqual(path.stat().st_mode & 0o077, 0)
        data = json.loads(path.read_text())
        self.assertEqual(data['status'], status)
        self.assertEqual(data['events'], events)
        self.assertEqual('error' in data, status == 'FAIL')
        return data

    def test_acquire_hold_release_under_a_separate_bounded_unit(self):
        self.assertEqual(probe.run_probe(self.build), 0)
        instance = self.report('PASS', ['acquired', 'held', 'released'])['instance']
        self.assertRegex(instance, '^[0-9a-f]{32}$')
        auth, unit = self.launch.call_args_list
        self.assertEqual(auth.args[0], ['/usr/bin/sudo', '-v'])
        cmd = unit.args[0]
        self.assertTrue(auth.kwargs['check'] and unit.kwargs['check'])
        self.assertEqual(cmd[:4], ['/usr/bin/sudo', '-n', '--', '/usr/bin/systemd-run'])
        for flag in ('--unit=netvm-pci-probe-'+instance, '--property=RuntimeMaxSec=20s',
                     '--property=Restart=no', '--collect', '/usr/bin/systemd-inhibit',
                     '--what='+probe.pci_sleep.WHAT, '--mode=block', '--who=NetVM probe '+instance):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[-3:], ['--', '/usr/bin/sleep', '12'])
        self.assertGreaterEqual(self.now, 12)
        for query in self.held.call_args_list:
            self.assertEqual(query.args, ('NetVM probe '+instance,))
            self.assertFalse(query.kwargs.get('prefix'))
        self.assertEqual(self.guests.call_count, 3)
        for query in self.guests.call_args_list:
            self.assertEqual(query.args[0], ['/usr/bin/virsh', '-r', '-c', 'qemu:///system', 'list', '--name'])

    def test_never_acquired(self):
        self.held.side_effect = lambda who: False
        with self.assertRaisesRegex(ValueError, 'не подтвердил получение'):
            probe.run_probe(self.build)
        self.assertGreaterEqual(self.now, 5)
        self.report('FAIL', [])

    def test_disappears_during_hold(self):
        self.held.side_effect = lambda who: self.launch.call_count == 2 and self.now < 8
        with self.assertRaisesRegex(ValueError, 'раньше времени'):
            probe.run_probe(self.build)
        self.report('FAIL', ['acquired'])

    def test_not_released(self):
        self.held.side_effect = lambda who: self.launch.call_count == 2
        with self.assertRaisesRegex(ValueError, 'Снятие'):
            probe.run_probe(self.build)
        self.assertGreaterEqual(self.now, 18)
        self.report('FAIL', ['acquired', 'held'])

    def test_interrupt_preserves_last_confirmed_event(self):
        self.held.side_effect = [False, True, KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            probe.run_probe(self.build)
        self.report('INCOMPLETE', ['acquired'])

    def test_running_guest_blocks_before_authentication(self):
        self.guests.return_value = 'node-1\n'
        with self.assertRaisesRegex(ValueError, 'выключены'):
            probe.run_probe(self.build)
        self.report('FAIL', [])
        self.launch.assert_not_called()
        self.held.assert_not_called()

    def test_guest_appears_while_waiting_for_sudo(self):
        self.guests.side_effect = ['', 'node-2\n']
        with self.assertRaisesRegex(ValueError, 'выключены'):
            probe.run_probe(self.build)
        self.report('FAIL', [])
        self.launch.assert_called_once_with(['/usr/bin/sudo', '-v'], check=True, timeout=180)

    def test_sudo_failure_does_not_start_a_service(self):
        self.launch.side_effect = subprocess.CalledProcessError(1, 'sudo')
        with self.assertRaises(subprocess.CalledProcessError):
            probe.run_probe(self.build)
        self.report('FAIL', [])
        self.launch.assert_called_once()

    def test_existing_owner_cannot_satisfy_probe(self):
        self.held.side_effect = lambda who: True
        with self.assertRaisesRegex(ValueError, 'зарегистрирован'):
            probe.run_probe(self.build)
        self.report('FAIL', [])
        self.launch.assert_not_called()
