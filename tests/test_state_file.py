"""Simulate interruption of local state publication without touching the actual deployment."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import backup_freebsd as cold
import profiles
import service_state
import state_file
import sys_net_disk as disk


class StateFile(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path=self.root/'state.json'
        self.path.write_text('{"previous":true}')
        self.old=self.path.stat()
        self.enterContext(patch.object(cold,'POWER',self.path))
        self.enterContext(patch.object(disk,'STATE',self.root))
        self.enterContext(patch.object(disk,'RECORD',self.path))
        self.writers=(cold._save,disk.save,lambda row:profiles.write_state(self.path,row,replace=True),
                      lambda row:service_state.save(self.path,row))
        self.other=self.root/'.netvm-state-previous'
        self.other.write_text('other transaction')

    def check_original(self):
        self.assertTrue(os.path.samestat(self.path.stat(),self.old))
        self.assertEqual(self.path.read_text(),'{"previous":true}')
        self.assertEqual(set(self.root.iterdir()),{self.path,self.other})
        self.assertEqual(self.other.read_text(),'other transaction')

    def test_partial_json_and_interruption_preserve_previous_record(self):
        for write in self.writers:
            with self.subTest(writer=write):
                with self.assertRaises(TypeError):
                    write({'phase':'new','unfinished':object()})
                self.check_original()
                with patch.object(state_file.os,'fsync',side_effect=KeyboardInterrupt),self.assertRaises(KeyboardInterrupt):
                    write({'phase':'new'})
                self.check_original()
                with patch.object(state_file.os,'replace',side_effect=OSError('publish')),self.assertRaisesRegex(OSError,'publish'):
                    write({'phase':'new'})
                self.check_original()

    def test_sync_file_before_publish_and_directory_after(self):
        fsync=os.fsync
        events=[]
        def sync(fd):
            directory=stat.S_ISDIR(os.fstat(fd).st_mode)
            events.append(('directory' if directory else 'file',json.loads(self.path.read_text())))
            fsync(fd)
        previous={'previous':True}
        for index,write in enumerate(self.writers):
            new={'sequence':index}
            with patch.object(state_file.os,'fsync',side_effect=sync):
                write(new)
            self.assertEqual(events,[('file',previous),('directory',new)])
            self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
            self.assertEqual(set(self.root.iterdir()),{self.path,self.other})
            previous=new
            events.clear()

    def test_directory_error_propagates_and_keeps_complete_published_record(self):
        for index,write in enumerate(self.writers):
            record={'sequence':index}
            with patch.object(state_file.os,'fsync',side_effect=[None,OSError('directory')]), \
                 self.assertRaisesRegex(OSError,'directory'):
                write(record)
            self.assertEqual(json.loads(self.path.read_text()),record)
            self.assertEqual(set(self.root.iterdir()),{self.path,self.other})

    def test_profile_backup_does_not_replace_existing_destination(self):
        with self.assertRaises(FileExistsError):
            profiles.write_state(self.path,{'active':'new'})
        self.check_original()
        dest=self.root/'backup.json'
        with patch.object(state_file.os,'fsync',wraps=os.fsync) as sync:
            profiles.write_state(dest,{'active':'new'})
        self.assertEqual(sync.call_count,2)
        self.assertEqual(json.loads(dest.read_text()),{'active':'new'})
        self.assertEqual(dest.stat().st_nlink,1)
        self.assertEqual(set(self.root.iterdir()),{self.path,self.other,dest})

    def test_never_unlink_a_substituted_file(self):
        def replace(staged,dest):
            staged.rename(self.root/'interrupted')
            staged.write_text('unrelated')
            raise OSError('collision')
        with patch.object(state_file.os,'replace',side_effect=replace),self.assertRaisesRegex(OSError,'collision'):
            cold._save({'phase':'new'})
        substitute,=set(self.root.iterdir())-{self.path,self.other,self.root/'interrupted'}
        self.assertEqual(substitute.read_text(),'unrelated')
        self.assertEqual(self.path.read_text(),'{"previous":true}')
