"""Use only synthetic ss records and an isolated proc tree."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import socks_process as processes


FLOW = ('10.137.0.2',54321,'10.137.0.45',2048)
UID = str(os.getuid()).encode()
ROW = (b'ESTAB  0  0  10.137.0.2:54321  10.137.0.45:2048  '
       b'users:(("Socket Process",pid=1234,fd=9)) uid:'+UID+b' ino:808 sk:1 cgroup:/private\n')


class Attribution(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(processes,'_PROC',root))
        pid = root/'1234'
        (pid/'fd').mkdir(parents=True)
        self.exe = pid/'exe'
        self.exe.symlink_to('/private/component/firefox')
        self.fd = pid/'fd/9'
        self.fd.symlink_to('socket:[808]')
        self.clock = self.enterContext(patch.object(processes.time,'monotonic',return_value=1.0))
        self.run = self.enterContext(patch.object(subprocess,'run',
                        return_value=subprocess.CompletedProcess([],0,ROW,b'')))
        self.apps = processes.Processes()

    def test_exact_flow_and_bounded_numeric_query(self):
        self.assertEqual(self.apps.lookup(*FLOW),('firefox',1234))
        self.run.assert_called_once()
        args,kw = self.run.call_args
        self.assertEqual(args[0],['ss','-Htnp','-e','dst','10.137.0.45:2048'])
        self.assertLessEqual(kw['timeout'],0.5)
        self.assertEqual(kw['stdin'],subprocess.DEVNULL)
        for flow in [('10.137.0.3',*FLOW[1:]),(FLOW[0],54322,*FLOW[2:]),
                     (*FLOW[:2],'10.137.0.46',FLOW[3]),(*FLOW[:3],2049),FLOW[2:]+FLOW[:2]]:
            self.assertIsNone(self.apps.lookup(*flow))

    def test_keepalive_timer_and_separate_listener_snapshots_in_one_burst(self):
        self.exe.unlink()
        self.exe.symlink_to('/usr/bin/curl')
        # Fedora's ss -e reports active timers between the owner and uid.
        curl = ROW.replace(b'Socket Process',b'curl').replace(b' uid:',b' timer:(keepalive,59sec,0) uid:')
        second = curl.replace(b':2048 ',b':2049 ').replace(b'fd=9',b'fd=10').replace(b'ino:808',b'ino:809')
        self.fd.with_name('10').symlink_to('socket:[809]')
        self.run.side_effect = [subprocess.CompletedProcess([],0,row,b'') for row in (curl,second)]
        for port in (2048,2049,2048,2049):
            self.assertEqual(self.apps.lookup(*FLOW[:3],port),('curl',1234))
        self.assertEqual([call.args[0][-1] for call in self.run.call_args_list],
                         ['10.137.0.45:2048','10.137.0.45:2049'])

    def test_listener_burst_has_global_limit_including_failures(self):
        self.run.side_effect = PermissionError()
        for port in range(2048,2090):
            self.assertIsNone(self.apps.lookup(*FLOW[:3],port))
        self.assertEqual(self.run.call_count,4)
        self.clock.return_value += 1
        self.assertIsNone(self.apps.lookup(*FLOW))
        self.assertEqual(self.run.call_count,5)

    def test_device_bound_client_keeps_its_numeric_address(self):
        bound = ROW.replace(b'10.137.0.2:',b'10.137.0.2%virbr-netvm:')
        self.run.return_value.stdout = bound
        self.assertEqual(self.apps.lookup(*FLOW),('firefox',1234))
        self.run.return_value.stdout = bound + ROW
        self.assertIsNone(processes.Processes().lookup(*FLOW))

    def test_mapped_ipv4_and_cache_across_clients_recheck_the_descriptor(self):
        mapped = ROW.replace(b'10.137.0.2:',b'[::ffff:10.137.0.2]:').replace(
                b'10.137.0.45:',b'[::ffff:10.137.0.45]:')
        self.run.return_value.stdout = mapped+ROW.replace(b':54321',b':54322').replace(
                b'fd=9',b'fd=10').replace(b'ino:808',b'ino:809')
        self.fd.with_name('10').symlink_to('socket:[809]')
        self.assertEqual(self.apps.lookup(*FLOW),('firefox',1234))
        self.assertEqual(self.apps.lookup(FLOW[0],54322,*FLOW[2:]),('firefox',1234))
        self.fd.unlink()
        self.fd.symlink_to('socket:[111]')
        self.assertIsNone(self.apps.lookup(*FLOW))
        self.run.assert_called_once()
        self.clock.return_value += 0.3
        self.run.return_value.stdout = ROW.replace(b'ino:808',b'ino:111')
        self.assertEqual(self.apps.lookup(*FLOW),('firefox',1234))
        self.assertEqual(self.run.call_count,2)

    def test_ambiguous_closed_missing_or_untrusted_entries_are_not_attributed(self):
        for data in (ROW+ROW, ROW+ROW.split(b'users:')[0]+b'\n',
                     ROW.replace(b'fd=9)',b'fd=9),("other",pid=77,fd=8)'),
                     ROW.replace(b'ESTAB',b'FIN-WAIT-1'),ROW.replace(b'ino:808',b''),
                     ROW.replace(b'fd=9',b'fd=0'),ROW.replace(b'pid=1234',b'pid=1235'),
                     ROW.replace(b'uid:'+UID,b'uid:'+str(os.getuid()+1).encode()),
                     ROW.replace(b'Socket Process',b'a\x1b[32m')):
            with self.subTest(data=data):
                self.run.return_value.stdout = data
                self.assertIsNone(processes.Processes().lookup(*FLOW))
        self.run.return_value.stdout = ROW.replace(b'uid:'+UID+b' ',b'')
        with patch.object(processes.os,'getuid',return_value=os.getuid()+1):
            self.assertIsNone(processes.Processes().lookup(*FLOW))

    def test_no_arguments_paths_or_diagnostics_are_relayed(self):
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            for name in ('app --password=secret','name\nsecret','bad\x1b[31m','x'*90):
                self.exe.unlink()
                self.exe.symlink_to('/private/'+name)
                self.assertIsNone(self.apps.lookup(*FLOW))
            for failure in (FileNotFoundError(),PermissionError(),subprocess.TimeoutExpired('ss',0.25),
                            subprocess.CompletedProcess([],1,ROW,b'private error')):
                self.run.reset_mock()
                self.run.side_effect = [failure]
                self.clock.return_value += 1
                for port in range(54321,54421):
                    self.assertIsNone(self.apps.lookup(FLOW[0],port,*FLOW[2:]))
                self.run.assert_called_once()
        self.assertEqual(out.getvalue()+err.getvalue(),'')

    def test_invalid_queries_skip_scanning(self):
        for bad in (('example.org',*FLOW[1:]),(FLOW[0],0,*FLOW[2:]),
                    (*FLOW[:2],'127.0.0.1\n',2048),(*FLOW[:3],True),(*FLOW[:3],'22 or :80')):
            self.assertIsNone(self.apps.lookup(*bad))
        self.run.assert_not_called()
