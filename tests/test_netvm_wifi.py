"""Guest protocol tests with no real SSIDs, sockets or network commands."""
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import netvm_wifi as wifi
import ssh_access as access


def payload(ssid='test', password='test-password'):
    return (json.dumps(dict(ssid=ssid,password=password))+'\n').encode()


class Request(unittest.TestCase):
    def test_requests(self):
        self.assertIsNone(wifi.request(b'{}\n'))
        self.assertEqual(wifi.request(payload('я'*16,'A'*64)),wifi.Network(('я'*16).encode().hex(),'a'*64))
        # Published WPA-PSK test vector.
        self.assertEqual(wifi.request(payload('IEEE','password')),
                         wifi.Network('49454545','f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e'))

    def test_security_only_accepts_named_policy_with_credentials(self):
        for value in (None, '', False, 'rsn', 'wpa2-ccmp\n', ['CCMP'], 'TKIP'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                wifi.request(json.dumps(dict(json.loads(payload()), security=value)).encode())
        with self.assertRaises(ValueError):
            wifi.request(b'{"security":"wpa2-ccmp"}')

    def test_reject_ambiguous_open_or_malformed_input(self):
        for raw in (b'{}\n{}',b'{}\n\n',b' '*2047+b'{}',b'null',b'[]',b'{"ssid": "x"}',
                    b'{"ssid":"x","ssid":"y","password":"12345678"}',
                    b'{"ssid":"x","password":"12345678","action":"add"}',
                    payload(None),payload(''),payload('я'*17),payload('a\nb'),payload('a\x7f'),
                    payload(password=''),payload(password=11111111),payload(password='s'*7),
                    payload(password='x'*64),payload(password='a'*65),payload(password='\t'*8)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                wifi.request(raw)


class HostDiagnostics(unittest.TestCase):
    def test_explicit_security_never_downgrades_or_retries(self):
        network = dict(json.loads(payload()), security='wpa2-ccmp')
        for reply, error in ((b'NETVM_WIFI_OK\n', b''), (b'', b'Invalid Wi-Fi request\n'),
                             (b'NETVM_WIFI_OK WPA2 CCMP\n', b'')):
            result = subprocess.CompletedProcess([],int(bool(error)),reply,error)
            with patch.object(subprocess,'run',return_value=result) as ssh, redirect_stdout(StringIO()) as out:
                if error or reply == b'NETVM_WIFI_OK\n':
                    with self.assertRaisesRegex(ValueError, '--update-wifi' if error else 'режима'):
                        access.wifi_request(['ssh'],network,wait_saved=True)
                else:
                    access.wifi_request(['ssh'],network)
                    self.assertIn('Подтверждены WPA2',out.getvalue())
                ssh.assert_called_once()
                self.assertEqual(json.loads(ssh.call_args.kwargs['input']),network)
                self.assertNotIn(network['password'],out.getvalue())

    def test_only_known_status_messages_are_reported(self):
        for error, detail in ((b'Wi-Fi association not confirmed','wpa_supplicant'),
                              (b'DHCP lease missing','аренда DHCP'),
                              (b'IPv4 address does not match DHCP lease','IPv4 на wlan0'),
                              (b'Expected one default route over wlan0','маршрут'),
                              (b'Default gateway does not match DHCP lease','Шлюз wlan0'),
                              (b'DHCP lease missing\ntest-password','версию образа')):
            result = subprocess.CompletedProcess([],1,b'test-password',error+b'\n')
            for mode, network in (('status',None),('apply',json.loads(payload('private-network')))):
                with self.subTest(mode=mode,error=error), patch.object(subprocess,'run',return_value=result), \
                        redirect_stdout(StringIO()) as events, self.assertRaises(ValueError) as failure:
                    access.wifi_request(['ssh'],network)
                self.assertIn(detail,str(failure.exception))
                self.assertIn(f'mode={mode} ssh_rc=1 elapsed=', events.getvalue())
                for private in ('test-password','private-network'):
                    self.assertNotIn(private,events.getvalue()+str(failure.exception))

    def test_timeout_keeps_remote_text_private(self):
        exc = subprocess.TimeoutExpired('ssh',100,output=b'test-password',stderr=b'test-password')
        with patch.object(subprocess,'run',side_effect=exc), redirect_stdout(StringIO()) as events, \
                self.assertRaisesRegex(ValueError, 'таймаут SSH') as failure:
            access.wifi_request(['ssh'],json.loads(payload()))
        self.assertNotIn('test-password',events.getvalue()+str(failure.exception))


class ColdBootStatus(unittest.TestCase):
    def setUp(self):
        self.ssh = self.enterContext(patch.object(access.subprocess,'run'))
        self.clock = self.enterContext(patch.object(access,'time'))
        self.now = 0
        self.clock.monotonic.side_effect=lambda:self.now
        self.clock.sleep.side_effect=self.advance
        self.missing = subprocess.CompletedProcess([],1,b'',b'DHCP lease missing\n')

    def advance(self,seconds):
        self.now += seconds

    def test_wait_radio_rechecks_saved_profile_until_associated_and_leased(self):
        observer=self.enterContext(patch('ssh_access.observe_wifi'))
        observer.return_value.__enter__.side_effect=lambda: print('observe started')
        output=self.enterContext(redirect_stdout(StringIO()))
        self.ssh.side_effect = [
            None, None,  # SSH readiness and WPA socket
            subprocess.CompletedProcess([],1,b'',b'Wi-Fi association not confirmed\n'),
            self.missing, subprocess.CompletedProcess([],0,b'NETVM_WIFI_OK\n',b'')]
        with patch.object(access.endpoint,'deployed',return_value=access.endpoint.LEGACY), \
             patch.object(access,'pinned',return_value=('id',None,'known')), \
             patch.object(access,'identity',return_value='id'),patch.object(access,'configure'):
            access.main(['wifi'],wait_radio=True,prompt_adapter=True)
        observer.assert_called_once()
        observer.return_value.__exit__.assert_called_once()
        self.assertLess(output.getvalue().index('observe started'),output.getvalue().index('СЕЙЧАС вставьте'))
        probes = self.ssh.call_args_list[2:]
        self.assertEqual([c.kwargs['input'] for c in probes],[b'{}\n']*3)
        self.assertEqual([c.kwargs['timeout'] for c in probes],[45,43,41])

    def test_no_retry_for_changes_regular_status_or_unrelated_errors(self):
        for wait, network, code, error in (
                (False,None,1,b'DHCP lease missing'),
                (True,json.loads(payload()),1,b'Wi-Fi association not confirmed'),
                (True,None,1,b'No saved Wi-Fi profile'),
                (True,None,1,b'Active Wi-Fi profile mismatch'),
                (True,None,1,b'Malformed DHCP lease'),
                (True,None,1,b'Default gateway does not match DHCP lease'),
                (True,None,255,b'DHCP lease missing'),
                (True,None,1,b'doas: authentication failed'),
                (True,None,1,b'DHCP lease missing\nprivate')):
            self.ssh.reset_mock()
            self.ssh.return_value=subprocess.CompletedProcess([],code,b'',error+b'\n')
            with self.subTest(error=error),self.assertRaises(ValueError):
                access.wifi_request(['ssh'],network,wait_saved=wait)
            self.ssh.assert_called_once()
        self.clock.sleep.assert_not_called()

    def test_timeout_budget_includes_ssh_and_sleeps_and_preserves_last_error(self):
        def delayed(*args,**kwargs):
            self.advance(min(10,kwargs['timeout']))
            return self.missing
        self.ssh.side_effect=delayed
        with self.assertRaisesRegex(ValueError,'аренда DHCP'):
            access.wifi_request(['ssh'],wait_saved=True)
        self.assertEqual([c.kwargs['timeout'] for c in self.ssh.call_args_list],[45,33,21,9])
        self.assertEqual(self.now,45)


class Association(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(wifi, CONFIG=root/'config', LEASE=root/'lease', LOCK=root/'lock'))
        self.enterContext(patch.object(wifi.secrets,'token_hex',return_value='b'*32))
        self.enterContext(patch.object(wifi.time,'sleep'))
        self.enterContext(patch.object(wifi.time,'monotonic',side_effect=range(0,1000,3)))
        self.enterContext(patch.object(wifi.os,'umask'))
        self.enterContext(patch.object(wifi.os,'geteuid',return_value=0))
        self.enterContext(patch.object(wifi,'verify_radio'))
        self.enterContext(patch.object(wifi.signal,'signal'))
        self.enterContext(patch.object(wifi.signal,'alarm'))
        self.enterContext(patch.object(wifi.subprocess,'check_output',side_effect=self.ip))
        self.control = self.enterContext(patch.object(wifi,'control',side_effect=self.wpa))
        self.address = '192.0.2.3'
        self.gateway = '192.0.2.1'
        self.tag = ''
        self.acquire = True
        self.release = True
        self.failing = ''
        self.negotiated = ''
        self.original = 'ctrl_interface=/var/run/wpa_supplicant\nupdate_config=0\n'
        wifi.CONFIG.write_text(self.original)

    def ip(self, args, **kwargs):
        self.assertEqual(args[:3],['ip','-j','-4'])
        if args[3:] == ['addr','show','dev','wlan0']:
            return json.dumps([dict(addr_info=[dict(local=self.address,scope='global')])])
        self.assertEqual(args[3:],['route','show','default'])
        return json.dumps([dict(dst='default',dev='wlan0',gateway=self.gateway)])

    def lease(self):
        wifi.LEASE.write_text('192.0.2.3 192.0.2.1\n')

    def wpa(self, command):
        if command == self.failing:
            raise OSError('internal details: test-password')
        if command == 'STATUS':
            return 'wpa_state=COMPLETED\nid_str='+self.tag+'\n'+self.negotiated
        if command == 'ADD_NETWORK':
            return '1'
        if command == 'DISCONNECT' and self.release:
            wifi.LEASE.unlink(missing_ok=True)
        if command == 'SELECT_NETWORK 1':
            self.tag = 'b'*32
            if self.acquire:
                self.lease()
        if command == 'REASSOCIATE':
            self.tag = 'a'*32
            self.lease()
        return 'OK'

    def previous(self):
        self.tag = 'a'*32
        self.original = wifi.profile(wifi.request(payload('previous')),self.tag)
        wifi.CONFIG.write_text(self.original)
        self.lease()

    def invoke(self, raw, success=False):
        out, err = StringIO(),StringIO()
        with patch.object(sys,'argv',['netvm-wifi']), patch.object(sys,'stdin') as stdin, \
                redirect_stdout(out), redirect_stderr(err):
            stdin.buffer = BytesIO(raw)
            result = wifi.main()
        self.assertEqual(result,0 if success else 1)
        ok = 'NETVM_WIFI_OK WPA2 CCMP\n' if b'wpa2-ccmp' in raw else 'NETVM_WIFI_OK\n'
        self.assertEqual(out.getvalue(),ok if success else '')
        self.assertEqual(bool(err.getvalue()),not success)
        self.assertNotIn('test-password',err.getvalue())
        self.assertNotIn('internal details',err.getvalue())
        return err.getvalue()

    def test_only_verified_profile_is_saved_and_reapplying_is_read_only(self):
        raw = payload('Имя "with spaces"')
        self.invoke(raw,True)
        self.assertEqual(wifi.CONFIG.stat().st_mode & 0o777,0o600)
        self.assertEqual(wifi.CONFIG.read_text(),wifi.profile(wifi.request(raw),'b'*32))
        self.assertNotIn('test-password',wifi.CONFIG.read_text())
        self.assertNotIn('test-password',str(self.control.call_args_list))
        self.control.reset_mock()
        self.invoke(raw,True)
        self.invoke(b'{}\n',True)
        self.assertEqual([call.args for call in self.control.call_args_list],[('STATUS',),('STATUS',)])

    def test_explicit_rsn_and_pairwise_ccmp_survive_reload_with_ap_group_tkip(self):
        raw = json.dumps(dict(json.loads(payload()),security='wpa2-ccmp')).encode()
        self.negotiated = 'key_mgmt=WPA2-PSK\npairwise_cipher=CCMP\ngroup_cipher=TKIP'
        self.invoke(raw,True)
        calls = [call.args[0] for call in self.control.call_args_list]
        for option in ('proto RSN','pairwise CCMP'):
            self.assertLess(calls.index('SET_NETWORK 1 '+option),calls.index('SELECT_NETWORK 1'))
            self.assertIn('    '+option.replace(' ','=')+'\n',wifi.CONFIG.read_text())
        self.assertNotIn('group=',wifi.CONFIG.read_text())
        self.assertFalse(any(' group ' in cmd for cmd in calls))
        self.control.reset_mock()
        self.invoke(raw,True)
        self.control.assert_called_once_with('STATUS')
        self.negotiated = 'key_mgmt=WPA2-PSK\npairwise_cipher=TKIP'
        self.assertIn('CCMP not confirmed', self.invoke(b'{}'))

    def test_unconfirmed_security_restores_previous_without_saving(self):
        raw = json.dumps(dict(json.loads(payload()),security='wpa2-ccmp')).encode()
        for mode in ('', 'key_mgmt=WPA-PSK\npairwise_cipher=CCMP',
                     'key_mgmt=WPA2-PSK\npairwise_cipher=TKIP'):
            self.previous()
            self.negotiated = mode
            self.assertIn('CCMP not confirmed', self.invoke(raw))
            self.assertEqual(self.tag,'a'*32)
            self.assertEqual(wifi.CONFIG.read_text(),self.original)

    def test_status_requires_saved_network_matching_ip_and_gateway(self):
        self.assertEqual(self.invoke(b'{}'), 'No saved Wi-Fi profile\n')
        self.previous()
        self.tag = 'b'*32
        self.assertEqual(self.invoke(b'{}'), 'Active Wi-Fi profile mismatch\n')
        self.tag = 'a'*32
        for invalid, reason in (('', 'Malformed DHCP lease'),
                                ('192.0.2.8 192.0.2.1','IPv4 address does not match DHCP lease'),
                                ('192.0.2.3 192.0.2.2','Default gateway does not match DHCP lease')):
            wifi.LEASE.write_text(invalid)
            self.assertEqual(self.invoke(b'{}'), reason+'\n')
        wifi.LEASE.unlink()
        self.assertEqual(self.invoke(b'{}'), 'DHCP lease missing\n')

    def test_radio_specific_and_ipv4_failures_are_distinguishable(self):
        self.previous()
        with patch.object(wifi, 'status', return_value={'wpa_state':'DISCONNECTED','ssid':'test-password'}):
            self.assertEqual(self.invoke(b'{}'), 'Wi-Fi association not confirmed\n')
        with patch.object(wifi.subprocess,'check_output',side_effect=OSError('test-password')):
            self.assertEqual(self.invoke(b'{}'), 'Cannot inspect IPv4 configuration\n')
        address = [dict(addr_info=[dict(local=self.address,scope='global')])]
        route = dict(dev='wlan0',gateway=self.gateway)
        for routes in ([], [dict(route,dev='other')], [route,route]):
            with patch.object(wifi, 'ip', side_effect=[address, routes]):
                self.assertEqual(self.invoke(b'{}'), 'Expected one default route over wlan0\n')
        self.assertEqual(self.control.call_args_list[0].args, ('STATUS',))

    def test_lock_contention_is_reported_without_starting_radio(self):
        with patch.object(wifi.fcntl,'flock',side_effect=BlockingIOError('test-password')):
            self.assertEqual(self.invoke(payload()),'Wi-Fi operation already running\n')
        self.control.assert_not_called()

    def test_switch_does_not_accept_stale_lease(self):
        self.previous()
        self.release = False
        self.assertIn('Previous DHCP lease',self.invoke(payload()))
        self.assertEqual(self.tag,'a'*32)
        self.assertEqual(wifi.CONFIG.read_text(),self.original)

    def test_failed_switch_restores_previous_or_reports_recovery_failure(self):
        self.previous()
        self.acquire = False
        self.assertEqual(self.invoke(payload()), 'DHCP lease missing\n')
        self.assertEqual(wifi.CONFIG.read_text(),self.original)
        self.invoke(b'{}',True)
        self.failing = 'RECONFIGURE'
        self.assertIn('recovery',self.invoke(payload()))
        self.assertEqual(wifi.CONFIG.read_text(),self.original)

    def test_save_failure_never_commits_partial_configuration(self):
        self.previous()
        with patch.object(wifi.os,'replace',side_effect=OSError('full')):
            self.assertEqual(self.invoke(payload()), 'Cannot save Wi-Fi profile\n')
        self.assertEqual(wifi.CONFIG.read_text(),self.original)
        self.assertEqual({wifi.CONFIG,wifi.LEASE,wifi.LOCK},set(wifi.CONFIG.parent.iterdir()))
        self.invoke(b'{}',True)

    def test_backend_errors_never_expose_request_or_traceback(self):
        self.failing = 'SELECT_NETWORK 1'
        self.invoke(payload())
        self.assertEqual(wifi.CONFIG.read_text(),self.original)
        self.invoke(payload()+b'{}')
