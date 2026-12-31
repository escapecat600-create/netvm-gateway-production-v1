"""Kill an isolated journal writer on both sides of each externally visible change."""
import errno
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_journal as journal


class Interruptions(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.profile = {'uuid':'example', 'token':'fixture-secret'}
        self.identity = {'net_uuid':'uplink', 'primary_uuid':'primary', 'inode':'42'}
        self.node = SimpleNamespace(DIRECTORY=self.home, NAME='example-gateway',
                                    binding=lambda profile:self.identity)
        self.path = self.home/'operation.json'
        self.enterContext(patch.object(journal,'boot_tag',return_value='0'*12))

    def enter(self, action):
        return journal.operation(self.node,self.profile,action)

    def cut(self, stage):
        action = 'stop' if stage.split('-')[0] in ('shutdown','disable','detach','remove') else 'start'
        pid = os.fork()
        if pid == 0:
            try:
                with self.enter(action):
                    if stage != 'provision':
                        journal.bind(self.identity)
                    journal.record(stage)
                    os.kill(os.getpid(),signal.SIGKILL)
            except BaseException:
                os._exit(10)
            os._exit(11)
        _, status = os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),-signal.SIGKILL)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.profile['token'], self.path.read_text())
        data = json.loads(self.path.read_text())
        self.assertEqual((data['stage'],data['action']), (stage,action))
        with patch.object(journal,'boot_tag',return_value='1'*12):
            with self.assertRaisesRegex(ValueError,stage), self.enter('start'):
                self.fail('Запуск поверх прерванной операции')
            with self.assertRaisesRegex(ValueError,stage), self.enter('status'):
                self.fail('Неожиданный успешный статус')
            with self.enter('stop'):
                journal.bind(self.identity)
                journal.record('remove-done')
        self.assertFalse(self.path.exists())
        with self.enter('start'):
            journal.record('provision')
        self.assertFalse(self.path.exists())

    def test_refuse_changed_disk_or_profile(self):
        with self.assertRaises(EOFError), self.enter('start'):
            journal.bind(self.identity)
            journal.record('create')
            raise EOFError
        original = self.path.read_bytes()
        for data in (self.identity,self.profile):
            with patch.dict(data, foreign=True), self.assertRaises(ValueError), self.enter('stop'):
                self.fail('Принята изменённая привязка')
            self.assertEqual(self.path.read_bytes(),original)

    def test_failed_publication_preserves_previous_phase(self):
        with self.assertRaises(OSError), self.enter('start'):
            journal.record('link')
            with patch.object(journal,'write_json',side_effect=OSError(errno.ENOSPC,'full')):
                journal.record('link-done')
        self.assertEqual(json.loads(self.path.read_bytes())['stage'],'link')
        with self.assertRaises(EOFError), self.enter('stop'):
            journal.record('shutdown')
            raise EOFError
        self.assertEqual(json.loads(self.path.read_bytes())['stage'],'shutdown')

    def test_torn_or_foreign_journal_stops_before_mutation(self):
        self.path.write_text('{')
        self.path.chmod(0o600)
        with self.assertRaises(ValueError), self.enter('stop'):
            self.fail('Нет подтверждения операции')
        self.path.rename(self.home/'foreign')
        self.path.symlink_to(self.home/'foreign')
        with self.assertRaises(OSError), self.enter('start'):
            self.fail('Журнал по ссылке')
        self.assertEqual((self.home/'foreign').read_text(),'{')

    def test_closed_rollback_and_success_leave_no_pending_action(self):
        with self.assertRaises(EOFError), self.enter('start'):
            journal.record('link')
            journal.record('rollback-done')
            raise EOFError
        self.assertFalse(self.path.exists())

    def test_status_does_not_create_journal(self):
        with self.enter('status'):
            self.assertFalse(self.path.exists())
        self.assertFalse(self.path.exists())


for stage in sorted(journal.STAGES):
    setattr(Interruptions,'test_kill_at_'+stage.replace('-','_'),lambda self, s=stage: self.cut(s))
