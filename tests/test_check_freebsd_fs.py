"""The in-guest fsck return code alone cannot certify a clean cold copy."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import check_freebsd_fs as scan

GOOD = b"""NETVM_READY
da0: Write Protected
NETVM_UNMOUNTED
NETVM_EFI 0 1 123 1 0 0 0
NETVM_UFS 0 1 12345 1 0 1
NETVM_CHECKED
NETVM_END
"""


class Filesystems(unittest.TestCase):
    def test_hotplug_only_in_read_only_mode(self):
        image = Path('/some/path,unexpected.qcow2')
        command = scan._command(image)
        self.assertIn('pc,accel=tcg',command)
        self.assertNotIn('-netdev',command)
        self.assertEqual(command[command.index('-nic')+1],'none')
        spec = json.loads(command[command.index('-blockdev')+1])
        self.assertIs(spec['read-only'],True)
        self.assertIs(spec['file']['read-only'],True)
        self.assertEqual(spec['file']['filename'],str(image))
        self.assertNotIn('scsi-hd',' '.join(command))
        self.assertIn('fsck_ufs -fn /dev/da0p5',scan.PROBE)
        self.assertIn('fsck_msdosfs -n /dev/da0p2',scan.PROBE)

    def test_clean_fsck_and_dirty_flags_are_distinct(self):
        statuses, summary = scan._results(GOOD)
        self.assertEqual(statuses,{'p2':'PASS','p5':'PASS'})
        self.assertIn('fs_clean=1',summary)
        dirty = GOOD.replace(b'EFI 0 1 123 1 0 0 0',b'EFI 8 1 123 1 1 1 0')
        dirty = dirty.replace(b'1 12345 1 0 1',b'1 12345 1 0 0')
        statuses, summary = scan._results(dirty)
        self.assertEqual(statuses,{'p2':'DIRTY','p5':'UNCLEAN'})
        self.assertIn('rc=0 phases=5/5 NO_WRITE fs_clean=0',summary)

    def test_partial_reports_and_missing_readonly_flags_are_inconclusive(self):
        for row in GOOD.splitlines():
            with self.subTest(row=row), self.assertRaises(ValueError):
                scan._results(GOOD.replace(row,b''))
        for data in [GOOD+GOOD, GOOD+b'panic:',GOOD.replace(b'12345',b'1245'),
                     GOOD.replace(b'12345',b'21345'),GOOD.replace(b'EFI 0 1',b'EFI 0 0')]:
            with self.assertRaises(ValueError):
                scan._results(data)

    def test_unexpected_diagnostic_lines_prevent_success_even_on_rc_zero(self):
        data = GOOD.replace(b'EFI 0 1 123 1 0 0 0',b'EFI 0 1 123 1 0 0 1')
        data = data.replace(b'1 12345 1 0 1',b'1 12345 1 1 1')
        statuses, summary = scan._results(b'sensitive\n'+data)
        self.assertEqual(statuses,{'p2':'FAIL','p5':'FAIL'})
        self.assertNotIn('sensitive',summary)

    def private_copies(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(scan.os,'geteuid',return_value=1000))
        self.enterContext(patch.object(scan.trace_freebsd,'BUILD',root))
        self.enterContext(patch.object(scan.trace_freebsd,'RECEIPT',root/'receipt'))
        (root/'receipt').write_text('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
        (root/'base').touch(mode=0o600)
        (root/'disk').touch(mode=0o600)
        (root/'work').mkdir(mode=0o700)
        return root/'disk', root/'work', root/'base'

    def test_reject_backing_chain_before_start(self):
        image,work,base = self.private_copies()
        meta = {'virtual-size':8<<30,'format-specific':{'data':{}},'filename':str(image),
                'format':'qcow2','backing-filename':'foreign'}
        with patch.object(scan.sp,'check_output',return_value=json.dumps(meta)), \
             patch.object(scan,'_media') as boot, self.assertRaises(ValueError):
            scan.check(image,work,base)
        boot.assert_not_called()

    def test_check_both_containers_and_preserve_unclean_result(self):
        image,work,base = self.private_copies()
        dirty = GOOD.replace(b'1 12345 1 0 1',b'1 12345 1 0 0')
        with patch.object(scan.qcow,'image_info',return_value=(8<<30,)) as info, \
             patch.object(scan.qcow,'check') as check, patch.object(scan,'_media'), \
             patch.object(scan,'_session',return_value=dirty), self.assertRaisesRegex(ValueError,'UNCLEAN'):
            scan.check(image,work,base)
        self.assertEqual(info.call_args_list,[call(image,None),call(base,None)])
        self.assertEqual(check.call_args_list,[call(image),call(base)])
        self.assertIn('fs_clean=0 UNCLEAN',(work/'fsck.txt').read_text())

    def test_timeout_normalized_without_console_or_command_line(self):
        paths = self.private_copies()
        with patch.object(scan.qcow,'image_info',side_effect=scan.sp.TimeoutExpired('sensitive',30)), \
             self.assertRaisesRegex(RuntimeError,'TimeoutExpired') as caught:
            scan.check(*paths)
        self.assertNotIn('sensitive',str(caught.exception))
