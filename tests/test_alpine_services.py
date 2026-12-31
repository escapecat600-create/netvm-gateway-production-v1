from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import test_alpine_boot as boot
import sys_net_disk as disk


class FirstBootKey(unittest.TestCase):
    missing = 'libguestfs: error: download: /etc/ssh/ssh_host_ed25519_key.pub: No such file or directory\n'

    def test_first_boot_reopens_read_only_view(self):
        wait = subprocess.CompletedProcess([],1,'',self.missing)
        ready = subprocess.CompletedProcess([],0,'ssh-ed25519 test\n','')
        with patch.object(disk.subprocess,'run',side_effect=[wait,ready]) as call, \
                patch.object(disk.time,'sleep') as sleep:
            self.assertEqual(disk.read_public_key(),ready.stdout)
        sleep.assert_called_once_with(5)
        self.assertEqual(call.call_count,2)
        for item in call.call_args_list:
            cmd = item.args[0]
            self.assertIn('--ro',cmd)
            self.assertIn('/dev/sda3:/:ro:ext4',cmd)
            self.assertEqual(cmd[-2:],['cat','/etc/ssh/ssh_host_ed25519_key.pub'])

    def test_no_retry_for_unrelated_failures_or_empty_file(self):
        for result in (subprocess.CompletedProcess([],1,'','mount failed'),
                       subprocess.CompletedProcess([],0,'','')):
            with patch.object(disk.subprocess,'run',return_value=result) as call, self.assertRaises(ValueError):
                disk.read_public_key()
            call.assert_called_once()

    def test_absence_has_bounded_wait(self):
        result = subprocess.CompletedProcess([],1,'',self.missing)
        with patch.object(disk.subprocess,'run',return_value=result) as call, \
                patch.object(disk.time,'sleep'), self.assertRaisesRegex(ValueError,'не виден'):
            disk.read_public_key()
        self.assertEqual(call.call_count,4)


def active(name):
    return '\n'.join(line for line in (ROOT/'scripts'/name).read_text().splitlines()
                     if not line.lstrip().startswith('#'))


class OpenRC(unittest.TestCase):
    def setUp(self):
        self.data = b''.join(f'NETVM_{name}_OK\r\n'.encode() for name in boot.CHECKS)

    def test_require_all(self):
        boot.results(self.data)
        self.assertTrue({'MAC_RANDOM','MAC_FIRST','MAC_SECOND'} <= set(boot.CHECKS))
        for label in boot.CHECKS:
            for bad in (self.data.replace(f'NETVM_{label}_OK'.encode(),b''),
                        self.data+f'NETVM_{label}_FAIL\r\n'.encode()):
                with self.assertRaisesRegex(ValueError,label):
                    boot.results(bad)

    def test_no_radio_at_boot(self):
        setup=active('alpine_guest_setup.sh')
        wlan=(ROOT/'scripts/alpine_wlan_setup.sh').read_text()
        self.assertNotIn('auto wlan0',setup)
        self.assertNotIn('need net wpa_supplicant',setup)
        self.assertIn('allowinterfaces wlan0\n',wlan)
        self.assertIn('need nftables networking',wlan)
        self.assertIn('rc_need="networking nftables"',setup)
        self.assertNotIn('hostapd',setup)
        self.assertNotIn('dnsmasq',setup)

    def test_guest_has_no_admin_listener(self):
        setup=active('alpine_guest_setup.sh')
        self.assertFalse(active('wifi_admin.cgi').strip())
        self.assertIn('exit 2',active('wifi_admin.sh'))
        self.assertNotIn('8080',setup)
        self.assertNotIn('rc-update add wifi-admin',setup)
        for setting in ('ListenAddress 10.137.1.1:22','DisableForwarding yes','PermitOpen none',
                        'AllowTcpForwarding no','AuthenticationMethods publickey','AllowUsers alpine',
                        'permit nopass alpine as root cmd /usr/local/sbin/netvm-wifi args'):
            self.assertIn(setting,setup.splitlines())
        for name in ('customize_alpine.sh','stage_sys_net.sh'):
            self.assertIn('netvm_wifi.py',active(name))
            self.assertNotIn('wifi_admin.cgi',active(name))

    def test_offline_inspection_requires_current_cli_and_no_web(self):
        expected = 'a'*64
        rows = ['false']*len(disk.LEGACY_WEB)+['true',expected]
        with patch.object(subprocess,'check_output',return_value='\n'.join(rows)+'\n') as run:
            disk.check_wifi(Path('/disk'),expected)
            self.assertIn('--ro',run.call_args.args[0])
            self.assertIn('/dev/sda3:/:ro:ext4',run.call_args.args[0])
            for path in disk.LEGACY_WEB:
                self.assertIn('exists '+path,run.call_args.kwargs['input'])
            for index in range(len(rows)):
                bad = rows.copy()
                bad[index] = 'true' if bad[index]=='false' else 'false'
                run.return_value='\n'.join(bad)
                with self.assertRaisesRegex(ValueError,'веб-панель'):
                    disk.check_wifi(Path('/disk'),expected)
            run.side_effect = subprocess.TimeoutExpired('guestfish',90)
            with self.assertRaisesRegex(ValueError,'SSH CLI'):
                disk.check_wifi(Path('/disk'),expected)
