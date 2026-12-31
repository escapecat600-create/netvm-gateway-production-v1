"""A DHCP error must keep its original cause even if the snapshot fails."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import ssh_access as access
import wifi_snapshot as snapshot


class DhcpSnapshot(unittest.TestCase):
    row = b'DHCP 1 1 0 0 0 0 1 1 0 0 3 0 0\n'

    def test_only_bounded_numeric_counters(self):
        self.assertIn('loss=3',snapshot.describe(snapshot.parse(self.row)))
        self.assertIn('недоступен',snapshot.describe(snapshot.parse(b'DHCP 1 1 2 0 0 0 1 0 0 0 0 0 0\n')))
        for data in (self.row+b'private', self.row.replace(b'3', b'301'),
                     b'DHCP 1 1 0 0 0 0 1 0 0 0 3 0 0\n',b''):
            with self.assertRaises(ValueError):
                snapshot.parse(data)

    def test_one_snapshot_without_credentials_or_retry(self):
        for reply in (self.row,b'private',subprocess.TimeoutExpired('private',12)):
            log=StringIO()
            status=subprocess.CompletedProcess([],1,b'',b'DHCP lease missing\n')
            follow=reply if isinstance(reply,Exception) else subprocess.CompletedProcess([],0,reply,b'')
            with redirect_stdout(log),patch.object(subprocess,'run',side_effect=[status,follow]) as run,\
                    self.assertRaises(access.LeaseMissing):
                access.check_wifi(['ssh'],dict(ssid='private',password='private'))
            self.assertEqual(run.call_count,2)
            self.assertEqual(run.call_args.kwargs['input'],snapshot.SCRIPT.encode())
            self.assertNotIn('private',log.getvalue())
            self.assertIn('loss=3' if reply==self.row else '[WARN]',log.getvalue())

    def test_dhcp_followed_by_disconnect_never_prompts_for_a_new_password(self):
        errors=[subprocess.CompletedProcess([],1,b'',error)
                for error in (b'DHCP lease missing\n',b'Wi-Fi association not confirmed\n')]
        with patch.object(subprocess,'run',side_effect=errors),patch.object(access.time,'sleep'),\
                patch.object(access.time,'monotonic',side_effect=[0,1,2,44]),self.assertRaises(ValueError) as caught:
            access.check_wifi(['ssh'],wait_saved=True)
        self.assertNotIsInstance(caught.exception,access.SavedWifiUnavailable)
