"""Offline checks for the CLI-only Wi-Fi lab. Never start a service here."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def embedded(script, guest_file):
    text = (SCRIPTS / script).read_text()
    source = text.split(f"cat > {guest_file} <<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
    return compile(source, guest_file, 'exec')


class WifiLab(unittest.TestCase):
    ssh = '0: 0101890A:0016 00000000:0000 0A\n'

    def sockets(self, tcp, tcp6='', installed=None):
        check = embedded('test_openrc.sh', 'no_web.py')
        tables = {'tcp': tcp, 'tcp6': tcp6}
        with patch.object(Path, 'read_text', lambda path: 'header\n' + tables[path.name]), \
                patch('os.path.lexists', side_effect=lambda path: path == installed):
            exec(check, {})

    def test_require_ssh_without_other_tcp_listeners(self):
        self.sockets(self.ssh + '1: 0101890A:0016 0201890A:F001 01\n')
        for tcp, tcp6 in (
            ('', ''),
            ('0: 00000000:0016 00000000:0000 0A\n', ''),
            (self.ssh + '1: 0100007F:1F90 00000000:0000 0A\n', ''),
            (self.ssh + '1: 0101890A:1F90 00000000:0000 0A\n', ''),
            (self.ssh + '1: 00000000:1234 00000000:0000 0A\n', ''),
            (self.ssh, '0: ' + '0'*32 + ':1F90 00000000:0000 0A\n'),
        ):
            with self.subTest(tcp=tcp, tcp6=tcp6), self.assertRaises(SystemExit):
                self.sockets(tcp, tcp6)

    def test_reject_inactive_service_as_well(self):
        for path in ('/etc/init.d/wifi-admin', '/etc/runlevels/default/wifi-admin',
                     '/usr/local/bin/cgi_httpd.sh', '/var/www/wifi/cgi-bin/wifi_admin.cgi'):
            with self.subTest(path=path), self.assertRaises(SystemExit):
                self.sockets(self.ssh, installed=path)

    def test_pinned_ssh_cli_stdin_only(self):
        submit = embedded('alpine_radio_probe.sh', '/root/lab_submit.py')
        parts = ['ssid=Тестовая сеть', 'wpa_passphrase=ab$"C=de.f']
        for argv, data in (
            (['submit'], {}),
            (['submit', 'ap'], {'ssid': 'Тестовая сеть', 'password': 'ab$"C=de.f'}),
        ):
            with self.subTest(argv=argv), patch('sys.argv', argv), \
                    patch.object(Path, 'read_text', return_value='\n'.join(parts)), \
                    patch('subprocess.run') as run:
                run.return_value = subprocess.CompletedProcess([], 0, 'NETVM_WIFI_OK\n')
                exec(submit, {})
                args, options = run.call_args
                self.assertEqual(args[0][-2:], ['alpine@10.137.1.1', 'doas -n /usr/local/sbin/netvm-wifi'])
                self.assertIn('StrictHostKeyChecking=yes', args[0])
                self.assertIn('UserKnownHostsFile=/root/lab_known_hosts', args[0])
                for value in data.values():
                    self.assertNotIn(value, ' '.join(args[0]))
                self.assertEqual(json.loads(options['input']), data)
                self.assertTrue(options['input'].endswith('\n'))
                for code, reply, stderr, stage in (
                    (255, '', 'secret', 'SSH'),
                    (1, '', 'doas: secret', 'DOAS'),
                    (1, 'NETVM_WIFI_OK\n', 'secret', 'HELPER'),
                    (0, '', '', 'REPLY'),
                    (0, 'extra\nNETVM_WIFI_OK\n', '', 'REPLY'),
                ):
                    run.return_value = subprocess.CompletedProcess([], code, reply, stderr)
                    with self.assertRaisesRegex(SystemExit, f'^NETVM_ERROR_{stage}$'):
                        exec(submit, {})

    def test_no_web_client(self):
        for name in ('alpine_radio_probe.sh', 'alpine_service_probe.sh', 'stack_endpoint.sh'):
            source = (SCRIPTS / name).read_text()
            active = '\n'.join(line for line in source.splitlines() if not line.lstrip().startswith('#'))
            with self.subTest(name=name):
                self.assertNotIn('8080', active)
                self.assertNotIn('http.client', active)
                self.assertIn('/root/no_web.py', active)
                subprocess.run(['sh', '-n', SCRIPTS / name], check=True)

    def test_bad_password_requires_guest_rejection_and_preserved_profile(self):
        submit = embedded('alpine_radio_probe.sh', '/root/lab_submit.py')
        expected = 'Wi-Fi association not confirmed\n'
        args = ['submit', 'ap', '--wrong-password']
        with patch('sys.argv', args), \
                patch.object(Path, 'read_text', return_value='ssid=Lab\nwpa_passphrase=ExampleOnly'), \
                patch.object(Path, 'stat'), patch.object(Path, 'read_bytes', return_value=b'old') as data, \
                patch('subprocess.run') as run:
            run.return_value = subprocess.CompletedProcess([], 1, '', expected)
            exec(submit, {})
            request = json.loads(run.call_args.kwargs['input'])
            self.assertEqual(request['ssid'], 'Lab')
            self.assertNotEqual(request['password'], 'ExampleOnly')
            self.assertTrue(8 <= len(request['password']) <= 63)
            data.side_effect = [b'old', b'new']
            with self.assertRaisesRegex(SystemExit, 'NETVM_ERROR_PROFILE'):
                exec(submit, {})
            data.side_effect = None
            for code, reply, stderr, stage in (
                (255, '', expected, 'SSH'),
                (1, '', 'doas: access denied\n', 'DOAS'),
                (0, 'NETVM_WIFI_OK\n', '', 'REJECT'),
                (1, '', 'Invalid Wi-Fi request\n', 'REJECT'),
                (1, 'NETVM_WIFI_OK\n', expected, 'REJECT'),
                (1, '', 'Wi-Fi setup failed and recovery could not be confirmed\n', 'REJECT'),
            ):
                run.return_value = subprocess.CompletedProcess([], code, reply, stderr)
                with self.subTest(stage=stage), self.assertRaisesRegex(SystemExit, f'^NETVM_ERROR_{stage}$'):
                    exec(submit, {})


# DEPRECATED — original web panel tests, intentionally disabled.
# import io
# import runpy
# import unittest
# from pathlib import Path
# from unittest.mock import patch
#
# ROOT=Path(__file__).resolve().parents[1]
# wifi=runpy.run_path(str(ROOT/'scripts/wifi_admin.cgi'))
# env=wifi['update'].__globals__
#
#
# class Panel(unittest.TestCase):
#     def setUp(self):
#         self.commands=[]
#         self.failure=None
#         def control(command):
#             self.commands.append(command)
#             if self.failure and command.startswith(self.failure):
#                 raise wifi['WifiError'](command.split()[0])
#             return {'ADD_NETWORK':'12','STATUS':'id=4'}.get(command,'OK')
#         self.enterContext(patch.dict(env,control=control))
#
#     def test_password(self):
#         wifi['update']({'custom_ssid':'my network','psk':'ExampleOnly123'})
#         self.assertIn('SET_NETWORK 12 ssid 6d79206e6574776f726b',self.commands)
#         self.assertEqual(self.commands[-2:],['SELECT_NETWORK 12','SAVE_CONFIG'])
#         self.assertNotIn('REMOVE_NETWORK 4',self.commands)
#
#     def test_validation(self):
#         for bad in [{'ssid':'a','psk':'short'},{'ssid':'a\nb'},{'ssid':'я'*17},
#                     {'action':'remove','id':'-1'},{'action':'unknown'}]:
#             with self.assertRaises(ValueError):
#                 wifi['update'](bad)
#         self.assertEqual(self.commands,[])
#
#     def test_config_error(self):
#         self.failure='SET_NETWORK'
#         with self.assertRaises(wifi['WifiError']):
#             wifi['update']({'ssid':'test','psk':'examplePass'})
#         self.assertEqual(self.commands[-1],'REMOVE_NETWORK 12')
#         self.assertNotIn('SELECT_NETWORK 12',self.commands)
#
#     def test_save_error(self):
#         self.failure='SAVE_CONFIG'
#         with self.assertRaises(wifi['WifiError']):
#             wifi['update']({'ssid':'test','psk':'examplePass'})
#         self.assertEqual(self.commands[-2:],['REMOVE_NETWORK 12','SELECT_NETWORK 4'])
#
#     def request(self,body,origin='http://127.0.0.1:8080',extra=''):
#         stream=io.BytesIO((f'POST / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: {origin}\r\n'
#                            f'Content-Length: {len(body)}\r\n{extra}'
#                            'Content-Type: application/x-www-form-urlencoded\r\n\r\n'+body).encode())
#         return wifi['request'](stream)[0]
#
#     def test_origin(self):
#         for origin in ('http://127.0.0.1:9090','http://localhost:8080','null','https://example.org'):
#             self.assertEqual(self.request('action=disconnect',origin),403)
#         self.assertFalse(self.commands)
#
#     def test_bad_body(self):
#         for body in ('ssid=a&ssid=b','ssid=%xz','ssid='+'a'*2048):
#             self.assertEqual(self.request(body),400)
#         self.assertEqual(self.request('action=disconnect',extra='content-length: 17\r\n'),400)
#         self.assertFalse(self.commands)
#
#     def test_failed_radio_is_not_ready(self):
#         def offline(command):
#             raise OSError('down')
#         with patch.dict(env, control=offline):
#             code,body=wifi['request'](io.BytesIO(b'GET /cgi-bin/wifi_admin.cgi HTTP/1.1\r\n\r\n'))
#         self.assertEqual(code,503)
#         self.assertNotIn('content="ready"',body)
#
#     def test_html(self):
#         replies={'SCAN':'OK','PING':'PONG','STATUS':'wpa_state=DISCONNECTED\n<script>','SCAN_RESULTS':'head\nmac\tfreq\t-70\tflags\t<&>',
#                  'LIST_NETWORKS':'head\n2\t<ssid>\tany\t[CURRENT]'}
#         with patch.dict(env,control=replies.__getitem__),patch('time.sleep'):
#             page=wifi['page']()
#         self.assertIn('&lt;&amp;&gt;',page)
#         self.assertNotIn('<script>',page)
#         self.assertNotIn('<ssid>',page)
