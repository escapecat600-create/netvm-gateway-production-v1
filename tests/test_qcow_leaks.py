"""Exercise leaked-cluster recovery on throwaway disks with real QEMU tools."""
import hashlib
import json
from pathlib import Path
import select
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import qcow_recovery
import sys_net_disk as alpine


class QcowLeaks(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.disk=self.root/'guest.qcow2'
        self.guard=Mock()

    def create(self,path,base=None):
        backing=['-F','qcow2','-b',str(base)] if base else []
        subprocess.run(['qemu-img','create','-q','-f','qcow2','-o','cluster_size=65536',
                        *backing,str(path),'8M'],check=True,timeout=10)
        # Leave real guest data on both layers at different offsets.
        write='write -P 23 8192 4096' if base else 'write -P 42 0 4096'
        subprocess.run(['qemu-io','-f','qcow2','-c',write,str(path)],
                       capture_output=True,check=True,timeout=10)

    def check(self,path,expected):
        result=subprocess.run(['qemu-img','check','-f','qcow2','--output=json',str(path)],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,expected,result.stderr)
        return json.loads(result.stdout)

    def inject_leaks(self,*,corrupt=False):
        self.assertLess(self.disk.stat().st_size,8*65536)
        with self.disk.open('r+b') as image:
            image.seek(48)  # refcount table offset in a QCOW2 header
            image.seek(struct.unpack('>Q',image.read(8))[0])
            block=struct.unpack('>Q',image.read(8))[0]
            image.seek(block+2*8)
            image.write(struct.pack('>HH',1,1))  # Unreferenced clusters 8 and 9.
            image.truncate(10*65536)
            if corrupt:
                image.seek(block)
                image.write(bytes(2))  # Invalid refcount of the header itself.
        self.assertEqual(self.check(self.disk,2 if corrupt else 3)['leaks'],2)

    def test_overlay_preserves_base_contents_and_original(self):
        base=self.root/'base.qcow2'
        self.create(base)
        self.create(self.disk,base)
        original_base=base.read_bytes()
        self.inject_leaks()
        original=self.disk.read_bytes()
        digest=hashlib.sha256(original).hexdigest()
        inode=self.disk.stat().st_ino
        qcow_recovery.recover(self.disk,base,self.guard)
        self.assertGreaterEqual(self.guard.call_count,2)
        self.assertNotEqual(self.disk.stat().st_ino,inode)
        self.assertEqual(base.read_bytes(),original_base)
        backup=self.root/'.netvm-recovery'/('guest-'+digest)/'original.qcow2'
        self.assertEqual(backup.read_bytes(),original)
        self.check(self.disk,0)
        subprocess.run(['qemu-img','compare','-q','-f','qcow2','-F','qcow2',str(backup),str(self.disk)],
                       check=True,timeout=10)

    def test_failed_preparation_preserves_standalone_disk_and_allows_retry(self):
        self.create(self.disk)
        self.inject_leaks()
        original=self.disk.read_bytes()
        inode=self.disk.stat().st_ino
        def fail(candidate,source_digest):
            self.assertEqual(hashlib.sha256(original).hexdigest(),source_digest)
            self.assertNotEqual(candidate.stat().st_ino,inode)
            self.check(candidate,0)
            raise ValueError('simulated registration failure')
        with self.assertRaisesRegex(ValueError,'simulated registration failure'):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=fail)
        self.assertEqual(self.disk.stat().st_ino,inode)
        self.assertEqual(self.disk.read_bytes(),original)
        qcow_recovery.recover(self.disk,None,self.guard)
        self.check(self.disk,0)

    def test_clean_or_corrupt_with_leaks_never_published(self):
        self.create(self.disk)
        prepared=Mock()
        for state in ('clean','corrupt'):
            if state=='corrupt':
                self.inject_leaks(corrupt=True)
            original=self.disk.read_bytes()
            inode=self.disk.stat().st_ino
            with self.subTest(state=state),self.assertRaises(ValueError):
                qcow_recovery.recover(self.disk,None,self.guard,prepared=prepared)
            self.assertEqual(self.disk.read_bytes(),original)
            self.assertEqual(self.disk.stat().st_ino,inode)
            prepared.assert_not_called()

    def test_same_bytes_different_inode_during_preparation(self):
        self.create(self.disk)
        self.inject_leaks()
        original=self.disk.read_bytes()
        replacement=self.root/'replacement.qcow2'
        replacement.write_bytes(original)
        inode=replacement.stat().st_ino
        def swap(candidate,checksum):
            replacement.replace(self.disk)
        with self.assertRaises(ValueError):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=swap)
        self.assertEqual(self.disk.stat().st_ino,inode)
        self.assertEqual(self.disk.read_bytes(),original)

    def test_qemu_writer_opened_after_comparison_blocks_publication(self):
        self.create(self.disk)
        self.inject_leaks()
        original=self.disk.read_bytes()
        inode=self.disk.stat().st_ino
        def open_disk(candidate,checksum):
            # The interactive prompt confirms that qemu-io has opened the file.
            proc=self.enterContext(subprocess.Popen(['qemu-io','-f','qcow2',str(self.disk)],
                                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT))
            self.addCleanup(proc.communicate,input=b'quit\n',timeout=5)
            self.assertTrue(select.select([proc.stdout],[],[],5)[0])
            self.assertIn(b'qemu-io>',proc.stdout.read1(128))
        with self.assertRaises(BlockingIOError):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=open_disk)
        self.assertEqual(self.disk.stat().st_ino,inode)
        self.assertEqual(self.disk.read_bytes(),original)

    def test_refuse_damaged_backup_without_overwriting_it(self):
        self.create(self.disk)
        self.inject_leaks()
        original=self.disk.read_bytes()
        checksum=hashlib.sha256(original).hexdigest()
        backup=self.root/'.netvm-recovery'/('guest-'+checksum)/'original.qcow2'
        abort=Mock(side_effect=ValueError('interrupted'))
        with self.assertRaisesRegex(ValueError,'interrupted'):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=abort)
        self.assertEqual(backup.read_bytes(),original)
        backup.write_bytes(b'broken backup')
        prepared=Mock()
        with self.assertRaises(ValueError):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=prepared)
        prepared.assert_not_called()
        self.assertEqual(backup.read_bytes(),b'broken backup')
        self.assertEqual(self.disk.read_bytes(),original)

    def test_last_guard_refuses_publication(self):
        self.create(self.disk)
        self.inject_leaks()
        original=self.disk.read_bytes()
        inode=self.disk.stat().st_ino
        def changed(candidate,checksum):
            self.guard.side_effect=ValueError('guest started')
        with self.assertRaisesRegex(ValueError,'guest started'):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=changed)
        self.assertEqual(self.disk.stat().st_ino,inode)
        self.assertEqual(self.disk.read_bytes(),original)

    def test_interrupted_scratch_and_substitution(self):
        self.create(self.disk)
        self.inject_leaks()
        original=self.disk.read_bytes()
        folder=qcow_recovery.recovery_dir(self.disk,alpine.digest(self.disk))
        scratch=folder/'candidate.tmp'
        scratch.write_bytes(b'partial copy')
        qcow_recovery.write_json(folder/'candidate.json',alpine.identity(scratch))
        other=folder/'unrelated'
        other.write_bytes(b'unrelated')
        def substitute(candidate,checksum):
            other.replace(candidate)
        with self.assertRaises(ValueError):
            qcow_recovery.recover(self.disk,None,self.guard,prepared=substitute)
        with self.assertRaisesRegex(ValueError,'Временный файл'):
            qcow_recovery.recover(self.disk,None,self.guard)
        self.assertEqual(scratch.read_bytes(),b'unrelated')
        self.assertEqual(self.disk.read_bytes(),original)
        self.assertEqual((folder/'original.qcow2').read_bytes(),original)

    def test_bad_report_never_authorizes_recovery(self):
        expected={'filename':str(self.disk),'format':'qcow2','check-errors':0,'leaks':2}
        for field,value in [('corruptions',1),('check-errors',1),('leaks',True),
                            ('leaks-fixed',1),('filename','other')]:
            report=json.dumps({**expected,field:value})
            result=subprocess.CompletedProcess([],3,stdout=report)
            with self.subTest(field=field), patch.object(subprocess,'run',return_value=result), self.assertRaises(ValueError):
                qcow_recovery.check(self.disk,leaking=True)

    def registered_alpine(self):
        self.create(self.disk)
        self.inject_leaks()
        self.enterContext(patch.object(alpine,'DISK',self.disk))
        self.enterContext(patch.object(alpine,'RECORD',self.root/'sys-net.json'))
        self.enterContext(patch.object(alpine,'check_wifi'))
        self.enterContext(patch.object(alpine,'check_doas',return_value=False))
        self.enterContext(patch.object(qcow_recovery,'offline'))
        self.options=dict(reconcile=True,recovery_xml='<domain/>')
        alpine.save(dict(uuid='test',file=alpine.identity(self.disk),config={},phase='started',
                         wifi_control=alpine.WIFI_CONTROL,wifi_helper_sha256='a'*64))
        return alpine.read()

    def test_interruption_after_receipt_before_alpine_rename(self):
        record=self.registered_alpine()
        replace=qcow_recovery.os.replace
        def stop(src,dest):
            if dest==self.disk:
                raise OSError('stopped')
            replace(src,dest)
        with patch.object(qcow_recovery.os,'replace',side_effect=stop), self.assertRaisesRegex(OSError,'stopped'):
            alpine.verified('test',{},**self.options)
        self.assertIn('repair',alpine.read())
        self.assertEqual(alpine.identity(self.disk),record['file'])
        self.check(self.disk,3)
        updated=alpine.verified('test',{},**self.options)
        self.assertEqual(updated,dict(record,file=alpine.identity(self.disk)))
        self.assertEqual(updated,alpine.read())
        self.check(self.disk,0)

    def interrupt_alpine_after_rename(self):
        record=self.registered_alpine()
        save=alpine.save
        def stop(updated):
            if 'repair' not in updated:
                raise OSError('stopped')
            save(updated)
        with patch.object(alpine,'save',side_effect=stop), self.assertRaisesRegex(OSError,'stopped'):
            alpine.verified('test',{},**self.options)
        self.assertEqual(alpine.read()['file'],record['file'])
        self.assertEqual(alpine.read()['repair']['file'],alpine.identity(self.disk))
        self.check(self.disk,0)
        return record

    def test_after_alpine_rename_finish_without_second_repair(self):
        record=self.interrupt_alpine_after_rename()
        with patch.object(qcow_recovery,'recover') as repair:
            with self.assertRaises(ValueError):
                alpine.verified('test',{},running=True,**self.options)
            with self.assertRaises(ValueError):
                alpine.verified('test',{},reconcile=True,recovery_xml='changed')
            updated=alpine.verified('test',{},**self.options)
            repair.assert_not_called()
        self.assertNotEqual(updated['file'],record['file'])
        self.assertEqual(updated,dict(record,file=alpine.identity(self.disk)))
        self.assertEqual(alpine.read(),updated)

    def test_pending_alpine_rename_does_not_authorize_changed_bytes(self):
        self.interrupt_alpine_after_rename()
        pending=alpine.read()
        with self.disk.open('ab') as image:
            image.write(b'unexpected')
        with self.assertRaisesRegex(ValueError,'не совпал'):
            alpine.verified('test',{},**self.options)
        self.assertEqual(alpine.read(),pending)

    def test_repair_never_runs_during_inspection_or_first_boot(self):
        record=self.registered_alpine()
        with patch.object(qcow_recovery,'recover') as repair:
            with self.assertRaises(alpine.LeakedClusters):
                alpine.verified('test',{})
            for phase in ('registered','starting'):
                alpine.save(dict(record,phase=phase,sha256=alpine.digest(self.disk)))
                with self.assertRaises(alpine.LeakedClusters):
                    alpine.verified('test',{},**self.options)
            repair.assert_not_called()
