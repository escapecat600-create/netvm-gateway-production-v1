"""Public format fixtures taken from isolated 3proxy installations."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import socks_history as history
import socks_log as log

TARGET = log.Source('sys-firewall','freebsd','socks',log.endpoint.Endpoint('10.137.0.10',41080))
START = b'v1 1798700096 SOCKS 41080 00000 127.0.0.1 41080 127.0.0.1 0 0 0 0 Accepting'
WARN = b'v1 1798700098 SOCKS 41080 00000 0.0.0.0 0 127.0.0.1 0 0 0 3113 Warning:'
DENY = b'v1 1798700099 SOCK5 41080 00001 127.0.0.1 65535 127.0.0.1 18444 0 0 25 CONNECT'
OK = b'v1 1798700107 SOCK5 41080 00000 127.0.0.1 65534 127.0.0.1 18443 14 12 8011 CONNECT'


class History(unittest.TestCase):
    def test_service_events_are_not_client_requests(self):
        rows = [history.parse(line,TARGET) for line in (START,WARN,DENY,OK)]
        self.assertEqual(history.summary(rows),dict(requests=2,errors=1,codes={'00001':1},
                         service_events=2,warnings=1,tx=14,rx=12,max_ms=8011))
        self.assertIn('3proxy 00001 CONNECT',history.render(rows[2],TARGET))
        self.assertNotIn('REP=',history.render(rows[2],TARGET))
        self.assertEqual(rows[-1]['ts'],1798700107000000)
        self.assertEqual(rows[-1]['node'],TARGET.node)

    def test_reject_untrusted_fields_and_incomplete_read(self):
        for line in (OK+b' secret', OK+b'\033[31m',OK.replace(b'CONNECT',b'FORGED'),
                     OK.replace(b'41080',b'41081'), OK.replace(b'65534',b'65536'),
                     OK.replace(b'14 12',b'18446744073709551616 0'),OK.replace(b'v1',b'v2')):
            with self.subTest(line=line),self.assertRaises(ValueError):
                history.parse(line,TARGET)
        for data in (b'',OK+b'\n',b'X\nEND\n',OK+b'\n'+OK+b'\nEND\n'):
            with patch.object(history,'remote',return_value=(0,data)),redirect_stderr(StringIO()),self.assertRaises(ValueError):
                history.read([],TARGET,1)

    def test_snapshot_across_hour_boundary_and_guard_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/'private'
            code = history.READ.replace('/var/log/netvm-socks',str(root)).replace('stat -f %l','stat -c %h')
            def call():
                return subprocess.run(['/bin/sh','-s','--','3'],input=code.encode(),capture_output=True,timeout=4)
            self.assertEqual(call().stdout,b'MISSING\n')
            root.mkdir()
            older = root/'socks.log.2026.12.31-12'
            older.write_bytes(START+b'\n'+WARN+b'\n')
            newer = root/'socks.log.2026.12.31-13'
            newer.write_bytes(DENY+b'\n'+OK+b'\n')
            result = call()
            self.assertEqual(result.returncode,0,result.stderr)
            with patch.object(history,'remote',return_value=(0,result.stdout)):
                self.assertEqual(history.read([],TARGET,3),[history.parse(r,TARGET) for r in (WARN,DENY,OK)])
            newer.unlink()
            newer.symlink_to(older)
            self.assertNotEqual(call().returncode,0)

    def test_unknown_lines_never_reach_terminal(self):
        opt = log.options(['--node','primary','--socks','--summary','10','--json'])
        err,out = StringIO(),StringIO()
        with patch.object(history,'remote',return_value=(0,OK+b'\nsecret\nEND\n')),redirect_stderr(err),redirect_stdout(out):
            history.display([],TARGET,opt)
        self.assertNotIn('secret',out.getvalue()+err.getvalue())
        self.assertIn('GAP',err.getvalue())
        self.assertEqual(json.loads(out.getvalue())['requests'],1)

    def test_history_cli_limits(self):
        for flags in (['--summary','0'],['--history','5001'],['--history','3','--live'],
                      ['--summary','1','--seconds','2'],['--history','3','--listen','10.137.0.45:20347']):
            with self.assertRaises(SystemExit),redirect_stderr(StringIO()):
                log.options(['--node','primary','--socks',*flags])

    def test_output_is_bounded_even_on_hostile_guest(self):
        args = [sys.executable,'-I','-c']
        self.assertEqual(history.remote(args,'print("OK")',b'',8),(0,b'OK\n'))
        with self.assertRaises(ValueError):
            history.remote(args,'print("X"*50000)',b'',512)
