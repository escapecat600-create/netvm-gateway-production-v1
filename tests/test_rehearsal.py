"""Inject real child death around a private exchange. No host identities or devices."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rehearsal as lab


class Fixture(unittest.TestCase):
    split = False

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.disks = lab.prepare(self.work) if self.split else self.work
        self.pair = self.disks/'active.qcow2',self.disks/'spare.qcow2'
        for i,path in enumerate(self.pair):
            sp.run(['qemu-img','create','-q','-f','qcow2',str(path),'1M'],check=True)
            path.chmod(0o600)
            sp.run(['qemu-io','-f','qcow2','-c',f'write -P {i+1} 0 512',str(path)],
                   check=True,stdout=sp.DEVNULL)
        self.hashes = tuple(lab.qcow.digest(p) for p in self.pair)
        self.original = [p.stat().st_ino for p in self.pair]

    def trial(self,role='gateway-1'):
        def record(path):
            inode = path.stat().st_ino
            if role=='primary':
                return {}
            if role=='uplink':
                return {'uplink.json':dict(file=[path.stat().st_dev,inode],uuid='fixed')}
            return {k:dict(inode=str(inode),receipt='fixed') for k in ('disk.json','configured.json')}
        if role=='primary':
            base = self.disks/'base.qcow2'
            base.write_bytes(b'base')
            base.chmod(0o600)
        return lab.Exchange(self.work,role,tuple(record(p) for p in self.pair),split=self.split)


class Exchange(Fixture):
    def test_every_cut_and_repeated_completion(self):
        trial = self.trial()
        events = []
        lab.exercise(trial,self.hashes,lambda *row:events.append(row))
        self.assertEqual(len([r for r in events if not r[2]]),22)
        self.assertEqual([p.stat().st_ino for p in self.pair],self.original)
        for key in trial.names:
            self.assertEqual(lab.read(self.work/key),trial.reg[0][key])

    def test_interrupted_pair_not_exchanged_twice(self):
        trial = self.trial('uplink')
        lab.interrupt(trial,1,'exchanged')
        self.assertEqual(trial.layout(),1)
        self.assertEqual(lab.read(self.work/'uplink.json'),trial.reg[0]['uplink.json'])
        with self.assertRaises(ValueError):
            trial.apply(0,self.fail)
        with patch.object(sp,'run',side_effect=AssertionError('unexpected second exchange')):
            trial.apply(1,lambda _:None)
            trial.apply(1,self.fail)
        self.assertEqual(lab.read(self.work/'uplink.json'),trial.reg[1]['uplink.json'])

    def test_mixed_registration_must_be_a_known_prefix(self):
        trial = self.trial()
        lab.interrupt(trial,1,'sync')
        lab.write_json(self.work/'configured.json',trial.reg[1]['configured.json'])
        with self.assertRaisesRegex(ValueError,'порядок'):
            trial.apply(1,self.fail)

    def test_altered_reference_is_not_a_valid_resume(self):
        trial = self.trial()
        lab.interrupt(trial,1,'disk.json')
        foreign = dict(trial.reg[1]['disk.json'],receipt='other')
        lab.write_json(self.work/'disk.json',foreign)
        with self.assertRaises(ValueError):
            trial.apply(1,self.fail)
        self.assertEqual(lab.read(self.work/'disk.json'),foreign)

    def test_renamed_or_foreign_disk_blocks_writes(self):
        trial = self.trial()
        lab.interrupt(trial,1,'intent')
        self.pair[1].rename(self.work/'moved')
        self.pair[1].write_bytes(b'other')
        self.pair[1].chmod(0o600)
        with self.assertRaises(ValueError):
            trial.apply(1,self.fail)
        self.assertEqual(self.pair[1].read_bytes(),b'other')
        self.assertEqual(lab.qcow.digest(self.pair[0]),self.hashes[0])

    def test_changed_base_blocks_primary(self):
        trial = self.trial('primary')
        lab.interrupt(trial,1,'exchanged')
        trial.base.write_bytes(b'new base')
        with self.assertRaisesRegex(ValueError,'база'):
            trial.apply(1,self.fail)

    def test_conflicting_controller_cannot_start(self):
        trial = self.trial()
        with lab.locked(self.work,trial.root), self.assertRaises(BlockingIOError):
            trial.apply(1,self.fail)

    def test_torn_or_forged_journal(self):
        trial = self.trial()
        lab.interrupt(trial,1,'intent')
        for bad in [b'{"target":',json.dumps(dict(trial.state(1,True),role='uplink')).encode()]:
            trial.journal.write_bytes(bad)
            with self.assertRaises(ValueError):
                trial.apply(1,self.fail)
        self.assertEqual(trial.layout(),0)

    def test_occupied_path_never_replaced_on_setup(self):
        dest = self.work/'copy'
        dest.write_text('occupied')
        with self.assertRaises(FileExistsError):
            lab.duplicate(self.pair[0],dest,self.hashes[0])
        self.assertEqual(dest.read_text(),'occupied')


class Restart(Fixture):
    split = True

    def test_writer_and_checker_restart_without_parent_exchange_state(self):
        trial = self.trial('gateway-2')
        self.assertEqual(trial.journal.parent,self.work/'journal')
        self.assertEqual(trial.registrations,self.work/'registrations')
        self.assertEqual(trial.pair[0].parent,self.work/'disks')
        proof = trial.proof
        # A fork inheriting these objects would fail before the first registration.
        trial.reg[0]['disk.json']['receipt'] = 'corrupt parent memory'
        trial.files = ()
        with patch.object(lab.Exchange,'apply',side_effect=AssertionError('inherited writer')), \
                patch.object(lab.Exchange,'check_cut',side_effect=AssertionError('inherited checker')):
            lab.interrupt(trial,1,'disk.json')
            del trial
            lab._launch(self.work,proof,'check',1,'disk.json')
        writer = lab.Exchange.resume(self.work,proof)
        self.assertEqual(writer.progress(1),'continue')
        with self.assertRaises(ValueError):
            writer.apply(0,self.fail)
        writer.apply(1,lambda _:None)
        lab.interrupt(writer,0,'configured.json')
        del writer
        lab._launch(self.work,proof,'check',0,'configured.json')
        lab._launch(self.work,proof,'interrupt',0,'complete')
        before = {p:lab.private(p) for p in self.work.rglob('*') if p.is_file()}
        lab._launch(self.work,proof,'repeat',0)
        self.assertEqual(before,{p:lab.private(p) for p in self.work.rglob('*') if p.is_file()})
        self.assertEqual([p.stat().st_ino for p in self.pair],self.original)

    def test_replaced_plan_with_same_contents_has_different_identity(self):
        trial = self.trial()
        lab.interrupt(trial,1,'intent')
        lab.write_json(trial.manifest,lab.read(trial.manifest))
        with self.assertRaisesRegex(ValueError,'план'):
            lab.Exchange.resume(self.work,trial.proof)
        with self.assertRaises(ValueError):
            lab.interrupt(trial,1,'exchanged')
        self.assertEqual([p.stat().st_ino for p in self.pair],self.original)

    def test_replaced_directory_even_with_original_records_is_rejected(self):
        trial = self.trial('uplink')
        lab.interrupt(trial,1,'exchanged')
        with tempfile.TemporaryDirectory(dir=self.work.parent) as tmp:
            old = trial.registrations.rename(Path(tmp)/'old')
            trial.registrations.mkdir(mode=0o700)
            for path in old.iterdir():
                path.rename(trial.registrations/path.name)
            with self.assertRaises(ValueError):
                lab.Exchange.resume(self.work,trial.proof)
            with self.assertRaises(ValueError):
                trial.apply(1,self.fail)
            self.assertEqual(lab.read(trial.registrations/'uplink.json'),trial.reg[0]['uplink.json'])

    def test_unknown_files_links_and_unprotected_folders_block_recovery(self):
        trial = self.trial('primary')
        lab.interrupt(trial,1,'before-exchange')
        for folder in trial.folders:
            with self.subTest(folder=folder.name):
                extra = folder/'unexpected'
                extra.touch()
                with self.assertRaises(ValueError):
                    lab.Exchange.resume(self.work,trial.proof)
                extra.unlink()
                folder.chmod(0o750)
                with self.assertRaises(ValueError):
                    lab.Exchange.resume(self.work,trial.proof)
                folder.chmod(0o700)
        with tempfile.TemporaryDirectory(dir=self.work.parent) as tmp:
            link = Path(tmp)/'outside'
            os.link(trial.base,link)
            with self.assertRaises(ValueError):
                lab.Exchange.resume(self.work,trial.proof)
            link.unlink()
            trial.base.rename(link)
            trial.base.symlink_to(link)
            with self.assertRaises(ValueError):
                lab.Exchange.resume(self.work,trial.proof)
            self.assertEqual(link.read_bytes(),b'base')
        self.assertEqual([p.stat().st_ino for p in self.pair],self.original)

    def test_journal_types_and_duplicate_keys_are_checked_during_resume(self):
        trial = self.trial()
        lab.interrupt(trial,1,'intent')
        intent = trial.state(1,True)
        for document in (json.dumps(dict(intent,target=True)),json.dumps(dict(intent,pending=1)),
                         '{"target": 1,'+json.dumps(intent)[1:]):
            trial.journal.write_text(document)
            with self.assertRaises(ValueError):
                lab.Exchange.resume(self.work,trial.proof)
        self.assertEqual([p.stat().st_ino for p in self.pair],self.original)

    def test_replaced_disk_with_same_bytes_and_mtime_is_not_the_original(self):
        trial = self.trial('uplink')
        lab.interrupt(trial,1,'intent')
        disk = trial.pair[1]
        old = disk.stat()
        copy = disk.with_suffix('.copy')
        lab.duplicate(disk,copy,self.hashes[1])
        os.utime(copy,ns=(old.st_atime_ns,old.st_mtime_ns))
        copy.replace(disk)
        with self.assertRaisesRegex(ValueError,'диск'):
            lab.Exchange.resume(self.work,trial.proof)
        self.assertEqual(self.pair[0].stat().st_ino,self.original[0])
