"""Cold helper replacement on throwaway QCOW2 disks, with no libvirt or guest access."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import sys_net_disk as disk

OLD, NEW = (hashlib.sha256(bytes([n])*512).hexdigest() for n in (1,2))
XML = '<domain/>'
MAC = '52:54:00:ab:cd:ef'


@unittest.skipUnless(shutil.which('qemu-img') and shutil.which('qemu-io'), 'QEMU image tools')
class WifiDiskUpdate(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root/'sys-net.qcow2'
        self.enterContext(patch.multiple(disk,DISK=self.path,RECORD=root/'record.json'))
        self.offline = self.enterContext(patch.object(disk.qcow,'offline'))
        self.pending = self.enterContext(patch.object(disk,'journal_pending',return_value=False))
        self.enterContext(patch.object(disk,'check_wifi',side_effect=self.check_helper))
        self.doas = self.enterContext(patch.object(disk,'check_doas',return_value=False))
        subprocess.run(['qemu-img','create','-q','-f','qcow2',str(self.path),'8M'],check=True,timeout=10)
        self.io(self.path,'write',1)
        self.record = dict(phase='started',config={},uuid='test',file=disk.identity(self.path),
                           wifi_control=disk.WIFI_CONTROL,wifi_helper_sha256=OLD,sha256='a'*64)
        disk.save(self.record)
        self.original = self.path.read_bytes()

    def io(self,path,operation,pattern,offset=0):
        subprocess.run(['qemu-io','-f','qcow2','-c',f'{operation} -P {pattern} {offset} 512',str(path)],
                       capture_output=True,timeout=10,check=True)

    def check_helper(self,path,expected):
        # A sector represents the helper. Only the guestfish inspection is simulated.
        self.io(path,'read',{OLD:1,NEW:2}[expected])

    def edit(self,path):
        self.assertNotEqual(disk.identity(path),self.record['file'])
        self.assertEqual(self.original,path.read_bytes())
        self.io(path,'write',2)

    def resume(self):
        return disk.verified('test',{},reconcile=True,recovery_xml=XML)

    def test_update_then_idempotent_repeat(self):
        updated = disk.update_wifi(self.record,XML,NEW,self.edit)
        self.assertNotEqual(updated['file'],self.record['file'])
        self.assertEqual(updated,dict(self.record,file=disk.identity(self.path),wifi_helper_sha256=NEW))
        self.assertEqual(updated,disk.read())
        self.assertEqual(updated,self.resume())
        backup, = (self.path.parent/'.netvm-recovery').glob('*/original.qcow2')
        self.assertEqual(backup.read_bytes(),self.original)
        edit = Mock()
        self.assertEqual(disk.update_wifi(updated,XML,NEW,edit),updated)
        edit.assert_not_called()

    def test_pending_journal_cannot_skip_update_with_identical_helper(self):
        self.pending.return_value = True
        def replay_fails(path):
            self.assertNotEqual(path,self.path)
            self.io(path,'write',4,1024)
            raise ValueError('e2fsck rejected copy')
        with self.assertRaisesRegex(ValueError,'e2fsck rejected copy'):
            disk.update_wifi(self.record,XML,OLD,replay_fails)
        self.assertEqual(self.original,self.path.read_bytes())
        self.assertEqual(self.record,disk.read())

    def legacy_doas(self,path,expected,mac,*,allow_legacy):
        if path.read_bytes()!=self.original:
            return False
        if not allow_legacy:
            raise ValueError('wheel.conf')
        return True

    def migrate_policy(self,path):
        self.assertNotEqual(path,self.path)
        self.io(path,'write',9,1024)

    def test_existing_wifi_sha_still_requires_migration(self):
        self.doas.side_effect = self.legacy_doas
        with self.assertRaisesRegex(ValueError,'wheel.conf'):
            self.resume()
        with self.assertRaisesRegex(ValueError,'wheel.conf'):
            disk.update_wifi(self.record,XML,OLD,lambda path:None)
        self.assertEqual(self.record,disk.read())
        self.assertEqual(self.original,self.path.read_bytes())
        updated = disk.update_wifi(self.record,XML,OLD,self.migrate_policy)
        self.assertNotEqual(updated['file'],self.record['file'])
        self.assertEqual(updated,self.resume())
        self.assertEqual(updated['sha256'],self.record['sha256'])

    def test_registered_migration_binds_first_boot_copy_and_keeps_source_identity(self):
        self.doas.side_effect = self.legacy_doas
        original = disk.digest(self.path)
        record = dict(self.record,phase='registered',sha256=original)
        disk.save(record)
        with self.assertRaises(ValueError):
            self.parallel_install(record)
        with self.assertRaisesRegex(ValueError,'wheel.conf'):
            self.resume()
        after = disk.update_wifi(record,XML,OLD,self.migrate_policy)
        self.assertEqual(self.resume(),after)
        self.assertEqual((after['phase'],after['sha256']),('registered',original))
        self.assertEqual(after['first_boot_sha256'],disk.digest(self.path))
        self.io(self.path,'write',3,1024)
        with self.assertRaisesRegex(ValueError,'First boot'):
            self.resume()
        edit = Mock()
        with self.assertRaisesRegex(ValueError,'диск до первого'):
            disk.update_wifi(after,XML,NEW,edit)
        edit.assert_not_called()

    def test_first_boot_interrupted_policy_migration_resumes_both_sides(self):
        self.doas.side_effect = self.legacy_doas
        self.record = dict(self.record,phase='registered',sha256=disk.digest(self.path))
        disk.save(self.record)
        pending = self.interrupt(False)
        with self.assertRaisesRegex(ValueError,'wheel.conf'):
            self.resume()
        self.assertEqual(disk.resume_update(pending,XML),self.record)
        pending = self.interrupt(True)
        updated = self.resume()
        self.assertEqual(updated['first_boot_sha256'],pending['repair']['after'])
        self.assertEqual(updated['sha256'],self.record['sha256'])
        self.assertEqual(updated,self.resume())

    def test_reject_old_or_new_helper_mismatch(self):
        edit = Mock()
        with self.assertRaises(subprocess.CalledProcessError):
            disk.update_wifi(self.record,XML,NEW,edit)  # No actual change.
        self.assertEqual(disk.read(),self.record)
        self.assertEqual(self.path.read_bytes(),self.original)
        self.io(self.path,'write',3)
        edit.reset_mock()
        with self.assertRaises(subprocess.CalledProcessError):
            disk.update_wifi(self.record,XML,NEW,edit)
        edit.assert_not_called()

    def test_registration_and_domain_guarded_around_edit(self):
        edit = Mock()
        for extra in ({'phase':'registered'},{'repair':{}},{'config':{'other':'profile'}}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                disk.update_wifi(dict(self.record,**extra),XML,NEW,edit)
        edit.assert_not_called()
        def changed(path):
            self.edit(path)
            self.offline.side_effect = ValueError('guest started')
        with self.assertRaisesRegex(ValueError,'guest started'):
            disk.update_wifi(self.record,XML,NEW,changed)
        self.assertEqual(disk.read(),self.record)
        self.assertEqual(self.path.read_bytes(),self.original)

    def interrupt(self,after):
        replace = os.replace
        def stop(src,dest):
            if dest!=self.path or after:
                replace(src,dest)
            if dest==self.path:
                raise OSError('stopped')
        with patch.object(os,'replace',side_effect=stop), self.assertRaisesRegex(OSError,'stopped'):
            disk.update_wifi(self.record,XML,NEW,self.edit)
        pending = disk.read()
        self.assertEqual(pending['repair']['wifi_helper_sha256'],NEW)
        self.assertEqual(pending['wifi_helper_sha256'],OLD)
        with self.assertRaises(ValueError):
            disk.verified('test',{},running=True,reconcile=True,recovery_xml=XML)
        return pending

    def test_interruption_before_rename_keeps_old_helper(self):
        self.interrupt(False)
        self.assertEqual(self.resume(),self.record)
        self.assertEqual(self.path.read_bytes(),self.original)

    def test_interruption_after_rename_rechecks_new_helper(self):
        pending = self.interrupt(True)
        with patch.object(disk,'check_wifi',side_effect=ValueError('bad helper')), self.assertRaises(ValueError):
            self.resume()
        self.assertEqual(disk.read(),pending)
        self.assertEqual(self.resume(),dict(self.record,file=pending['repair']['file'],wifi_helper_sha256=NEW))

    def test_interruption_never_adopts_modified_image(self):
        pending = self.interrupt(True)
        self.io(self.path,'write',1)
        with self.assertRaises(ValueError):
            self.resume()
        self.assertEqual(disk.read(),pending)

    def parallel_sector(self, path, expected, mac, **options):
        if expected is None:
            return False
        self.assertEqual(mac,MAC)
        self.io(path,'read',{OLD:1,NEW:2}[expected],512)
        return False

    def parallel_install(self, record, checksum=NEW):
        return disk.update_parallel(record,XML,checksum,
                                    lambda path: self.io(path,'write',{OLD:1,NEW:2}[checksum],512),mac=MAC)

    def test_helpers_update_independently_and_reject_tampering(self):
        self.doas.side_effect = self.parallel_sector
        record = self.parallel_install(self.record,OLD)
        self.assertEqual(record,dict(self.record,file=disk.identity(self.path),parallel_helper_sha256=OLD,parallel_mac=MAC))
        updated = self.parallel_install(record)
        self.assertEqual(updated,dict(record,file=disk.identity(self.path),parallel_helper_sha256=NEW))
        edit = Mock()
        self.assertEqual(disk.update_parallel(updated,XML,NEW,edit,mac=MAC),updated)
        with self.assertRaises(ValueError):
            disk.update_parallel(updated,XML,NEW,edit,mac='52:54:00:fe:dc:ba')
        edit.assert_not_called()
        def damaged(path):
            self.io(path,'write',2)
            self.io(path,'write',1,512)
        with self.assertRaises(subprocess.CalledProcessError):
            disk.update_wifi(updated,XML,NEW,damaged)
        wifi = disk.update_wifi(updated,XML,NEW,lambda path:self.io(path,'write',2))
        self.assertEqual(self.resume(),dict(updated,file=disk.identity(self.path),wifi_helper_sha256=NEW))
        self.io(self.path,'write',3,512)
        for action in (self.resume, lambda: disk.update_parallel(wifi,XML,NEW,edit,mac=MAC),
                       lambda: disk.update_wifi(wifi,XML,OLD,edit)):
            with self.assertRaises(subprocess.CalledProcessError):
                action()
        edit.assert_not_called()

    def test_parallel_resume_distinguishes_both_sides_of_rename(self):
        self.doas.side_effect = self.parallel_sector
        replace = os.replace
        for after in (False,True):
            def stop(src,dest):
                if dest!=self.path or after:
                    replace(src,dest)
                if dest==self.path:
                    raise OSError('stopped')
            with patch.object(os,'replace',side_effect=stop), self.assertRaisesRegex(OSError,'stopped'):
                self.parallel_install(self.record)
            pending = disk.read()
            self.assertNotIn(disk.PARALLEL_SHA,pending)
            self.assertEqual(pending['repair'][disk.PARALLEL_SHA],NEW)
            self.assertEqual(pending['repair'][disk.PARALLEL_MAC],MAC)
            self.assertNotIn(disk.WIFI_SHA,pending['repair'])
            with self.assertRaises(ValueError):
                disk.verified('test',{},running=True,reconcile=True,recovery_xml=XML)
            if after:
                with patch.object(disk,'check_doas',side_effect=ValueError), self.assertRaises(ValueError):
                    self.resume()
                self.assertEqual(disk.read(),pending)
                self.assertEqual(self.resume(),dict(self.record,file=disk.identity(self.path),parallel_helper_sha256=NEW,
                                                    parallel_mac=MAC))
            else:
                self.assertEqual(self.resume(),self.record)
                self.assertEqual(self.path.read_bytes(),self.original)

    def test_second_link_upgrade_survives_interrupted_rename_and_wifi_update(self):
        links = {'sys-openbsd':dict(mac=MAC,token='a'*32),
                 'sys-netbsd':dict(mac='52:54:00:fe:dc:ba',token='b'*32)}
        def verify(path,expected,mac,*,peers=None,allow_legacy):
            if expected is not None:
                self.assertEqual(mac,MAC)
                self.assertEqual(peers,None if expected==OLD else links)
                self.io(path,'read',1 if expected==OLD else 2,512)
            return False
        self.doas.side_effect = verify
        original = self.parallel_install(self.record,OLD)
        rename = os.replace
        for after in (False,True):
            def interrupted(src,dest):
                if dest!=self.path or after:
                    rename(src,dest)
                if dest==self.path:
                    raise OSError('stopped')
            with patch.object(os,'replace',side_effect=interrupted), self.assertRaisesRegex(OSError,'stopped'):
                disk.update_parallel(original,XML,NEW,lambda path:self.io(path,'write',2,512),mac=MAC,peers=links)
            pending = disk.read()
            self.assertEqual(pending['repair'][disk.PARALLEL_PEERS],links)
            self.assertNotIn(disk.PARALLEL_PEERS,pending)
            if not after:
                self.assertEqual(self.resume(),original)
        recovered = self.resume()
        self.assertEqual(recovered[disk.PARALLEL_PEERS],links)
        self.assertEqual(recovered[disk.PARALLEL_SHA],NEW)
        edit = Mock()
        self.assertEqual(disk.update_parallel(recovered,XML,NEW,edit,mac=MAC,peers=links),recovered)
        with self.assertRaises(ValueError):
            disk.update_parallel(recovered,XML,OLD,edit,mac=MAC)
        edit.assert_not_called()
        updated = disk.update_wifi(recovered,XML,NEW,lambda path:self.io(path,'write',2))
        self.assertEqual(updated[disk.PARALLEL_PEERS],links)
        self.assertEqual(self.resume(),updated)

    def test_no_implicit_install_from_malformed_receipt(self):
        for sha,mac in [(False,MAC),(None,MAC),('invalid',MAC),('A'*64,MAC),(NEW,None),
                        (NEW,MAC.upper()),(NEW,MAC+'\n'),(NEW,'00:00:00:01:02:03')]:
            disk.save(dict(self.record,parallel_helper_sha256=sha,parallel_mac=mac))
            with self.assertRaises(ValueError):
                disk.read()
        disk.save(self.record)
        pending = self.interrupt(False)
        pending['repair'][disk.PARALLEL_SHA] = NEW
        disk.save(pending)
        with self.assertRaises(ValueError):
            self.resume()
        self.assertEqual(disk.read(),pending)
