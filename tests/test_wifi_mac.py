"""Verify the guest-only MAC policy without using any host network interface."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import netvm_wifi as wifi
import wifi_policy
import sys_net_disk as disk


class Radio(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.radio = self.path/'wlan0'
        (self.radio/'phy80211').mkdir(parents=True)
        self.permanent = '00:11:22:33:44:55'
        self.address = self.radio/'address'
        self.address.write_text(self.permanent)
        (self.radio/'phy80211/macaddress').write_text(self.permanent)
        (self.radio/'ifindex').write_text('23')
        self.enterContext(patch.object(wifi, 'RADIO', self.radio))
        self.enterContext(patch.object(wifi, 'RADIO_STATE', self.path/'state'))
        self.enterContext(patch.object(wifi, 'LOCK', self.path/'lock'))
        self.enterContext(patch.object(wifi, 'MAC_MODE', 'random'))
        self.run = self.enterContext(patch.object(wifi.subprocess,'run',side_effect=self.link))

    def link(self, args, **kwargs):
        self.assertEqual(args[:5], ['ip','link','set','dev','wlan0'])
        self.assertTrue(kwargs['check'])
        if args[5] == 'address':
            self.address.write_text(args[6])

    def test_unicast_local_and_distinct_from_current_and_permanent(self):
        with patch.object(wifi.secrets,'token_bytes',side_effect=[
                bytes.fromhex('001122334455'), bytes.fromhex('ff1122334455'), bytes(6)]):
            self.assertEqual(wifi.random_address('02:11:22:33:44:55','fe:11:22:33:44:55'),
                             '02:00:00:00:00:00')
        with patch.object(wifi.secrets,'token_bytes',return_value=b'\xff'*6):
            self.assertEqual(wifi.random_address('', ''), 'fe:ff:ff:ff:ff:ff')
            with self.assertRaises(wifi.WifiError):
                wifi.random_address('', 'fe:ff:ff:ff:ff:ff')

    def test_new_start_new_mac_status_has_no_side_effects(self):
        self.assertEqual(wifi_policy.mode_for(disk.digest(ROOT/'scripts/netvm_wifi.py')),'random')
        with patch.object(wifi.secrets,'token_bytes',side_effect=[bytes(6),b'\xff'*6]):
            wifi.prepare_radio()
            self.assertEqual(self.address.read_text(), '02:00:00:00:00:00')
            self.assertEqual([x.args[0][5] for x in self.run.call_args_list],['down','address','up'])
            self.run.reset_mock()
            wifi.verify_radio()
            wifi.verify_radio()
            self.run.assert_not_called()
            wifi.prepare_radio()
            self.assertEqual(self.address.read_text(),'fe:ff:ff:ff:ff:ff')
        (self.radio/'ifindex').write_text('99')
        with self.assertRaises(wifi.WifiError):
            wifi.verify_radio()

    def test_permanent_and_private_state(self):
        with patch.object(wifi,'MAC_MODE','permanent'),patch.object(wifi.secrets,'token_bytes') as rng:
            wifi.prepare_radio()
            self.assertEqual(self.address.read_text(),self.permanent)
            self.assertEqual([x.args[0][5:] for x in self.run.call_args_list],[['up']])
            self.address.write_text('02:11:22:33:44:55')
            with self.assertRaises(wifi.WifiError):
                wifi.verify_radio()
            wifi.prepare_radio()
            self.assertEqual(self.address.read_text(),self.permanent)
            rng.assert_not_called()

    def test_reset_after_up_refusal_noop_and_unknown_device_fail_closed(self):
        def reset(args,**kwargs):
            self.link(args,**kwargs)
            if args[5]=='up':
                self.address.write_text(self.permanent)
        for action in (reset,subprocess.CalledProcessError(1,'ip'),lambda *a,**kw: None):
            self.run.side_effect = action
            with self.assertRaises(wifi.WifiError):
                wifi.prepare_radio()
            self.assertFalse(wifi.RADIO_STATE.exists())
        (self.radio/'phy80211/macaddress').unlink()
        (self.radio/'addr_assign_type').write_text('3')
        with self.assertRaises(wifi.WifiError):
            wifi.prepare_radio()
        (self.radio/'addr_assign_type').write_text('0')
        self.run.side_effect=self.link
        wifi.prepare_radio()
        wifi.verify_radio()

    def test_dedicated_entry_point_is_not_available_via_doas(self):
        self.assertIn(b'netvm-wifi args\n',disk.WIFI_RULE)
        with patch.object(wifi.os,'geteuid',return_value=0),patch.dict(os.environ,DOAS_USER='alpine'), \
                patch.object(sys,'argv',['netvm-wifi','--prepare-radio']),patch.object(sys,'stderr'):
            self.assertEqual(wifi.main(),1)
        self.run.assert_not_called()
        with self.assertRaises(ValueError):
            wifi.request(b'{"mac":"permanent"}')

    def test_registered_mode_requires_matching_waiter(self):
        source = (ROOT/'scripts/netvm_wifi.py').read_bytes()
        current = hashlib.sha256(wifi_policy.render(source,'permanent')).hexdigest()
        self.assertEqual(disk.radio_mode({disk.WIFI_SHA:current}),'permanent')
        with patch.object(disk,'_guest_rows',return_value=['false']*len(disk.LEGACY_WEB)+['true',current]) as read:
            with self.assertRaisesRegex(ValueError,'netvm-wlan'):
                disk.check_wifi(self.path,current)
        self.assertIn('checksum sha256 /usr/local/bin/netvm-wlan', read.call_args.args[1])
