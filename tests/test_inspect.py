import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import inspect_freebsd as inspect


class Inspect(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(inspect.endpoint,'current',return_value=inspect.endpoint.Endpoint('10.137.0.25',8192)))

    @patch.object(inspect, 'fish')
    def test_partition(self, fish):
        fish.side_effect = [['/dev/sda1', '/dev/sda3'], ['efi', inspect.UFS.upper()]]
        self.assertEqual(inspect.root_partition(), '/dev/sda3')
        fish.assert_called_with('part-get-gpt-type /dev/sda 1', 'part-get-gpt-type /dev/sda 3')

    @patch.object(inspect, 'fish')
    def test_ambiguous(self, fish):
        fish.side_effect = [['/dev/sda1', '/dev/sda2'], [inspect.UFS]*2]
        with self.assertRaises(ValueError):
            inspect.root_partition()

    @patch.object(inspect.subprocess, 'run')
    def test_readonly(self, run):
        inspect.fish('list-partitions')
        self.assertIn('--ro', run.call_args.args[0])
        self.assertNotIn('--rw', run.call_args.args[0])

    @patch('sys.stdout', new_callable=io.StringIO)
    def test_summary(self, output):
        inspect.report('/etc/rc.conf', ['ifconfig_vtnet0="inet 10.137.0.25" # secret'])
        inspect.report('/var/log/messages', ['DHCP failed secret'])
        self.assertIn('10.137.0.25', output.getvalue())
        self.assertIn('failed', output.getvalue())
        self.assertNotIn('secret', output.getvalue())

    def disk(self, kind, source, fmt='qcow2'):
        return inspect.ET.fromstring(
            f'<domain><devices><disk device="disk" type="{kind}">'
            f'<driver type="{fmt}"/><source {source}/></disk>'
            '<disk device="cdrom"/></devices></domain>')

    @patch.object(inspect, 'virsh')
    def test_file(self, virsh):
        inspect.verify_disk(self.disk('file', f'file="{inspect.DISK}"'))
        virsh.assert_not_called()

    @patch.object(inspect, 'virsh')
    def test_volume_path(self, virsh):
        xml = self.disk('volume', 'pool="default" volume="sys-firewall.qcow2"')
        virsh.return_value = inspect.DISK
        inspect.verify_disk(xml)
        virsh.assert_called_once_with('vol-path', '--pool', 'default', 'sys-firewall.qcow2')
        virsh.return_value = '/tmp/other.qcow2'
        with self.assertRaises(ValueError):
            inspect.verify_disk(xml)

    @patch.object(inspect, 'virsh')
    def test_reject_other_disks(self, virsh):
        for xml in [self.disk('volume', 'pool="other" volume="sys-firewall.qcow2"'),
                    self.disk('volume', 'pool="default" volume="other.qcow2"'),
                    self.disk('file', 'file="/tmp/other"'),
                    self.disk('file', f'file="{inspect.DISK}"', 'raw')]:
            with self.assertRaises(ValueError):
                inspect.verify_disk(xml)
        virsh.assert_not_called()

    @patch('sys.stdout', new_callable=io.StringIO)
    def test_freebsd_boot(self, output):
        self.assertIn('/var/log/nuageinit.log', inspect.FILES)
        inspect.report('/etc/rc.conf', ['nuageinit_enable="YES"', 'hostname="sys-firewall"'])
        inspect.report('/usr/libexec/nuageinit', ['if obj.runcmd then'])
        inspect.report('/var/log/nuageinit.log', ['attempt to index a nil value: secret'])
        inspect.report('/etc/ssh/sshd_config', ['PasswordAuthentication yes # secret'])
        for term in ('nuageinit_enable = YES', 'hostname = sys-firewall', 'runcmd есть',
                     'nil value × 1', 'PasswordAuthentication yes'):
            self.assertIn(term, output.getvalue())
        self.assertNotIn('secret', output.getvalue())
