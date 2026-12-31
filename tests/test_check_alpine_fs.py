"""Non-zero exit status is not the only evidence of incomplete filesystem recovery."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import check_alpine_fs as driver

INFO = 'Filesystem features: has_journal extent orphan_file\nFilesystem state: clean\n'
ROWS = ['e2fsck 1.47.4 (6-Mar-2025)',*driver.PHASES,
        '/: 8963/223232 files (0.0% non-contiguous), 80103/231419 blocks']
OUTPUT = '\n'.join(ROWS)


class Filesystems(unittest.TestCase):
    def test_incomplete_journal_even_with_clean_state(self):
        self.assertTrue(driver.clean_ext4(INFO,0,OUTPUT))
        for flag in ('needs_recovery','orphan_present'):
            self.assertFalse(driver.clean_ext4(INFO.replace('extent',flag),0,OUTPUT))
        self.assertFalse(driver.clean_ext4(INFO+'Filesystem state: clean\n',0,OUTPUT))
        self.assertFalse(driver.clean_ext4(INFO.replace('has_journal',''),0,OUTPUT))
        self.assertFalse(driver.clean_ext4(INFO+'FS Error count: 1\n',0,OUTPUT))

    def test_declined_repair_or_incomplete_passes(self):
        self.assertFalse(driver.clean_ext4(INFO,1,OUTPUT))
        for extra in ('Warning: skipping journal recovery because doing a read-only filesystem check.',
                      'Free blocks count wrong (151320, counted=151316).\nFix? no',''):
            self.assertFalse(driver.clean_ext4(INFO,0,'\n'.join(ROWS[:-1]+[extra,ROWS[-1]])))
        for row in ROWS:
            self.assertFalse(driver.clean_ext4(INFO,0,OUTPUT.replace(row,'')))

    def test_efi_requires_clean_summary(self):
        text = 'fsck.fat 4.2 (2021-01-31)\nefi.fat: 11 files, 120684/237855 clusters\n'
        self.assertTrue(driver.clean_fat(0,text))
        self.assertFalse(driver.clean_fat(1,text))
        self.assertFalse(driver.clean_fat(0,'Dirty bit is set.\n'+text))
        self.assertFalse(driver.clean_fat(0,text.replace('efi.fat','other')))

    def test_exact_sector_map(self):
        parts = [dict(start=start,size=size,type=kind) for start,size,kind in driver.LAYOUT]
        table = dict(label='gpt',sectorsize=512,unit='sectors',partitions=parts)
        driver.layout(table)
        for change in (dict(sectorsize=4096),dict(label='dos'),dict(partitions=parts[::-1]),
                       dict(partitions=parts[:-1]+[dict(parts[-1],size=42)])):
            with self.assertRaises(ValueError):
                driver.layout(table|change)


FAT = 'fsck.fat 4.2 (2021-01-31)\nefi.fat: 11 files, 120684/237855 clusters\n'
DIRTY = FAT.replace('\nefi.fat:', """
There are differences between boot sector and its backup.
This is mostly harmless. Differences: (offset:original/backup)
  65:01/00
  Not automatically fixing this.
Dirty bit is set. Fs was not properly unmounted and some data may be corrupt.
 Automatically removing dirty bit.

Leaving filesystem unchanged.
efi.fat:""")
PENDING = INFO.replace('extent','needs_recovery orphan_present')


class Startup(unittest.TestCase):
    def setUp(self):
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work=self.root/'audit'
        self.work.mkdir(mode=0o700)
        self.image=self.root/'test.qcow2'
        self.image.write_bytes(b'original')
        self.image.chmod(0o600)
        self.before=driver.qcow.stamp(self.image)
        self.enterContext(patch.object(driver.qcow,'image_info',return_value=(1<<30,)))
        self.enterContext(patch.object(driver.qcow,'check'))
        self.enterContext(patch.object(driver.shutil,'disk_usage',return_value=SimpleNamespace(free=4<<30)))
        self.enterContext(patch.object(driver,'run',side_effect=self.run_tool))
        self.fat_results=[(1,DIRTY),(0,FAT)]
        self.infos=[PENDING,INFO]
        self.ext=(0,OUTPUT)
        self.replay=(0,'')
        self.tamper=False
        self.calls=[]

    def run_tool(self,tmp,*cmd,check=True):
        self.calls.append(cmd[0])
        rc,text=0,''
        if cmd[:2]==('sfdisk','--json'):
            parts=[dict(start=start,size=size,type=kind) for start,size,kind in driver.LAYOUT]
            text=driver.json.dumps(dict(partitiontable=dict(label='gpt',sectorsize=512,unit='sectors',partitions=parts)))
        elif cmd[0]=='dd':
            path=Path(tmp)/cmd[2].removeprefix('of=')
            with path.open('wb') as out:
                out.truncate(int(cmd[-2].removeprefix('count=')))
                if path.name=='efi.fat':
                    sector=bytearray(512)
                    sector[82:90]=b'FAT32   '
                    sector[12],sector[14],sector[50],sector[65]=2,32,6,len(self.fat_results)-1
                    out.write(sector)
                    sector[65]=0
                    sector[80]=int(self.tamper)
                    out.seek(6*512)
                    out.write(sector)
        elif cmd[0]=='fsck.fat':
            self.assertEqual(cmd,('fsck.fat','-n','efi.fat'))
            with (Path(tmp)/'efi.fat').open('rb') as f:
                self.assertEqual(f.read(66)[65],len(self.fat_results)-1)
            rc,text=self.fat_results.pop(0)
        elif cmd[0]=='tune2fs':
            text=self.infos.pop(0)
        elif cmd[0]=='env':
            self.assertEqual(cmd[1:7],('LIBGUESTFS_BACKEND=direct','guestfish','--rw','--format=raw','-a','root.ext4'))
            self.assertIn('ro',cmd)
            rc,text=self.replay
        elif cmd[0]=='e2fsck':
            self.assertEqual(cmd,('e2fsck','-fn','root.ext4'))
            rc,text=self.ext
        else:
            self.assertIn(cmd[0],('qemu-img','sfdisk'))
        return driver.sp.CompletedProcess(cmd,rc,text)

    def tearDown(self):
        self.assertEqual(self.before,driver.qcow.stamp(self.image))
        self.assertEqual(self.image.read_bytes(),b'original')
        self.assertFalse(any(p.is_dir() for p in self.work.iterdir()))

    def test_strict_check_still_rejects_pending(self):
        with self.assertRaises(ValueError):
            driver.check(self.image,self.work)
        self.assertNotIn('env',self.calls)
        self.assertEqual(self.calls.count('fsck.fat'),1)

    def test_startup_trial_accepts_only_verified_outcomes(self):
        self.assertEqual(driver.startup_check(self.image,self.work),dict(p1='DIRTY_ONLY',p3='REPLAY_OK'))
        self.assertEqual(self.calls.count('fsck.fat'),2)
        self.assertEqual(self.calls.count('tune2fs'),2)
        self.assertLess(self.calls.index('env'),self.calls.index('e2fsck'))

    def test_unknown_fat_results_not_accepted(self):
        for rc,text in [(0,DIRTY),(1,DIRTY.replace('65:01/00','65:03/00')),
                        (1,DIRTY+'Error\n'),(1,DIRTY.replace('4.2','4.2 Error'))]:
            self.assertFalse(driver._dirty_fat(rc,text))

    def test_backup_sector_differs(self):
        self.tamper=True
        with self.assertRaisesRegex(ValueError,'Секторы EFI'):
            driver.startup_check(self.image,self.work)
        self.assertNotIn('env',self.calls)

    def test_bad_fat_repeat(self):
        self.fat_results[1]=(1,FAT)
        with self.assertRaisesRegex(ValueError,'Повторная'):
            driver.startup_check(self.image,self.work)

    def test_replay_warning_or_failure(self):
        for self.replay in ((0,'Warning: missing journal'),(1,'')):
            self.fat_results=[(0,FAT)]
            self.infos=[PENDING]
            with self.assertRaisesRegex(ValueError,'журнала'):
                driver.startup_check(self.image,self.work)

    def test_replay_skipped_in_fsck(self):
        self.ext=(0,'Warning: skipping journal recovery\n'+OUTPUT)
        with self.assertRaisesRegex(ValueError,'p3 ext4 FAIL'):
            driver.startup_check(self.image,self.work)

    def test_replay_pending_state_persists(self):
        self.infos=[PENDING,PENDING]
        with self.assertRaisesRegex(ValueError,'p3 ext4 FAIL'):
            driver.startup_check(self.image,self.work)

    def test_error_count_prevents_replay(self):
        self.infos=[PENDING+'FS Error count: 1\n']
        with self.assertRaises(ValueError):
            driver.startup_check(self.image,self.work)
        self.assertNotIn('env',self.calls)

    def test_clean_needs_no_replay(self):
        self.fat_results=[(0,FAT)]
        self.infos=[INFO]
        self.assertEqual(driver.startup_check(self.image,self.work),dict(p1='PASS',p3='PASS'))
        self.assertNotIn('env',self.calls)
