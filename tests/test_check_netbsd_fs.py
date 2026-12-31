"""Offline FS checker boundaries, without access to real disks or QEMU."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import check_netbsd_fs as fs

GOOD = b"""NETVM_LABEL
NETVM_CHECK_A_01
** /dev/rld0a (NO WRITE)
** File system is already clean
** Last Mounted on /
** Phase 1 - Check Blocks and Sizes
** Phase 2 - Check Pathnames
** Phase 3 - Check Connectivity
** Phase 4 - Check Reference Counts
** Phase 5 - Check Cyl groups
18961 files, 491917 used, 3574186 free (802 frags, 446673 blocks, 0.0% fragmentation)
NETVM_RC_0
[   7.2066861] acpi0: entering state S5
"""


class OfflineCheck(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = root/'work'
        self.work.mkdir(mode=0o700)
        self.image = root/'test,readonly=off.qcow2'
        self.image.write_bytes(b'copy')
        self.image.chmod(0o600)
        self.media = self.enterContext(patch.object(fs,'_media'))
        self.info = self.enterContext(patch.object(fs.qcow_recovery,'image_info',return_value=(8*1024**3,)))
        self.qcow = self.enterContext(patch.object(fs.qcow_recovery,'check'))

    def test_guest_script_and_vm_use_only_read_only_target(self):
        subprocess.run(['/bin/sh','-n'],input=fs.SCRIPT,text=True,check=True,timeout=3)
        self.assertIn('fsck_ffs -fn /dev/rld0a',fs.SCRIPT)
        self.assertNotIn('mount -t',fs.SCRIPT)
        def run(cmd, **kwargs):
            self.assertEqual(cmd,fs._command(kwargs['pass_fds'][0]))
            for option,value in (('-accel','tcg'),('-nic','none'),('-boot','order=d,strict=on'),
                                 ('-cdrom','boot.iso')):
                self.assertEqual(cmd[cmd.index(option)+1],value)
            self.assertNotIn('vfio',' '.join(cmd))
            self.assertNotIn(self.image.name,' '.join(cmd))
            self.assertIn('readonly=on',cmd[cmd.index('-drive')+1])
            return subprocess.CompletedProcess(cmd,0,GOOD.replace(b'\n',b'\r\n'),b'')
        with patch.object(subprocess,'run',side_effect=run):
            self.assertEqual(fs.check(self.image,self.work),{'a':'PASS'})
        self.media.assert_called_once()
        folder,iso,script = self.media.call_args.args
        self.assertEqual((folder.parent,iso,script),(self.work,fs.ISO,fs.SCRIPT))
        self.assertFalse(folder.exists())
        self.qcow.assert_called_once_with(self.image)
        self.info.assert_called_once_with(self.image,None)
        self.assertIn('PASS',(self.work/'summary.txt').read_text())

    def test_rejects_unconfirmed_execution(self):
        for old,new in ((b'NETVM_LABEL',b''),(b'/dev/rld0a',b'/dev/rld0d'),(b'NO WRITE',b''),
                        (b'NETVM_CHECK_A_01',b'NETVM_CHECK_A_'),
                        (b'NETVM_RC_0',b'panic: trap\nNETVM_RC_0'),(b'entering state S5',b'')):
            with self.subTest(old=old,new=new), self.assertRaises(ValueError):
                fs._result(GOOD.replace(old,new))

    def test_rejects_bad_outcome_missing_phase_prompt_and_inconsistent_flag(self):
        self.assertEqual(fs._result(GOOD)[0],'PASS')
        for old,new in ((b'Phase 5',b'Phase 4'),(b'Phase 2',b''),(b'Check Connectivity',b'Other'),
                        (b'already clean',b'dirty'),(b'NETVM_RC_0',b'NETVM_RC_8'),
                        (b'NETVM_RC_0',b'REPAIR? no\nNETVM_RC_0'),
                        (b'NETVM_CHECK_A_01',b'NETVM_CHECK_A_02'),
                        (b'** File system is already clean\n',b'')):
            with self.subTest(old=old,new=new):
                self.assertEqual(fs._result(GOOD.replace(old,new))[0],'FAIL')

    def test_unclean_even_when_fsck_succeeds(self):
        unclean = GOOD.replace(b'** File system is already clean\n',b'').replace(
            b'NETVM_CHECK_A_01',b'NETVM_CHECK_A_02')
        with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],0,unclean)), \
             self.assertRaisesRegex(ValueError,'UNCLEAN'):
            fs.check(self.image,self.work)
        report = (self.work/'summary.txt').read_text()
        self.assertIn('rc=0 fs_clean=0x02 already_clean=0 warnings=none UNCLEAN',report)
        status,details = fs._result(unclean.replace(b'NETVM_RC_0',b'SUMMARY INFORMATION BAD\nNETVM_RC_0'))
        self.assertEqual(status,'FAIL')
        self.assertIn('warnings=summary',details)

    def test_sanitized_failure_summary(self):
        failure = GOOD.replace(b'NETVM_RC_0',b'private data\nNETVM_RC_8')
        with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],0,failure)), \
             self.assertRaisesRegex(ValueError,'rc=8') as err:
            fs.check(self.image,self.work)
        self.assertNotIn('private data',str(err.exception))
        report = (self.work/'summary.txt').read_text()
        self.assertNotIn('private data',report)
        self.assertIn('warnings=unclassified FAIL',report)

    def test_rejects_foreign_disks_and_dirty_workspace_before_media(self):
        link = self.work.parent/'other'
        link.symlink_to(self.image)
        with self.assertRaises(ValueError):
            fs.check(link,self.work)
        link.unlink()
        os.link(self.image,link)
        with self.assertRaises(ValueError):
            fs.check(self.image,self.work)
        link.unlink()
        (self.work/'boot.iso').symlink_to(self.image)
        with self.assertRaises(ValueError):
            fs.check(self.image,self.work)
        self.media.assert_not_called()
        self.assertEqual(self.image.read_bytes(),b'copy')

    def test_bad_image_or_early_replacement_cannot_boot(self):
        self.info.return_value = (2**30,)
        with patch.object(subprocess,'run') as command,self.assertRaises(ValueError):
            fs.check(self.image,self.work)
        self.media.assert_not_called()
        self.qcow.assert_not_called()
        command.assert_not_called()
        (self.work/'summary.txt').unlink()
        self.info.return_value = (8*2**30,)
        self.media.side_effect = lambda *args: self.image.write_bytes(b'changed')
        with patch.object(subprocess,'run') as command,self.assertRaisesRegex(ValueError,'Подмена'):
            fs.check(self.image,self.work)
        command.assert_not_called()

    def test_image_changes_mid_check_abort(self):
        def modify(*args,**kwargs):
            self.image.write_bytes(b'new')
            return subprocess.CompletedProcess([],0,GOOD)
        with patch.object(subprocess,'run',side_effect=modify),self.assertRaisesRegex(ValueError,'изменилась'):
            fs.check(self.image,self.work)
