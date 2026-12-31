"""A partial or interrupted trial must never be reported as a successful cycle."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import resilience as runner


class Trial(unittest.TestCase):
    def setUp(self):
        self.events = [dict(event='plan',count=1), dict(event='start',case='a'),
                       dict(event='end',case='a',outcome='PASS'),dict(event='done')]

    def test_cut_between_any_two_events(self):
        for n in range(len(self.events)):
            rows = runner.evaluate(self.events[:n],0)
            self.assertFalse(runner.summary(rows,1)['passed'])
        self.assertFalse(runner.summary(runner.evaluate(self.events,-9),1)['passed'])
        self.assertTrue(runner.summary(runner.evaluate(self.events,0),1)['passed'])

    def test_one_failure_cannot_be_averaged_away(self):
        rows = runner.evaluate(self.events,0)
        self.assertFalse(runner.summary(rows,2)['passed'])
        for status in ('FAIL','ERROR','SKIP','INCOMPLETE'):
            self.assertFalse(runner.summary(rows+[dict(rows[0],outcome=status)],2)['passed'])
        self.assertTrue(runner.summary(rows*2,2)['passed'])

    def test_missing_case_with_matching_exit_code(self):
        self.events[0]['count'] = 2
        self.assertFalse(runner.summary(runner.evaluate(self.events,0),1)['passed'])

    def test_reports_distinguish_qemu_pause_legacy_guest_sleep_and_host_sleep(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(runner,'REPORTS',tmp))
        folder = tmp/'20261230T000000000000Z-aaaaaaaa'
        folder.mkdir()
        for suites, model, expected in ((['power'],None,'сном внутри гостя'),
                                        (['power'],runner.POWER_MODEL,'Пауза процесса QEMU'),
                                        (['primary'],None,'Без запуска QEMU')):
            data = dict(runner.summary(runner.evaluate(self.events,0),1),suites=suites,repeat=1)
            if model:
                data['power_model'] = model
            (folder/'summary.json').write_text(json.dumps(data))
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(runner.inspect_run(),0)
            self.assertIn(expected,output.getvalue())
            self.assertIn('Физический сон хоста не проверялся',output.getvalue())

    def test_incomplete_latest_cannot_inherit_success(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(runner,'REPORTS',tmp))
        first = tmp/'20261230T000000000000Z-aaaaaaaa'
        first.mkdir()
        (first/'summary.json').write_text(json.dumps(runner.summary(runner.evaluate(self.events,0),1)))
        next_run = tmp/'20261230T000000000001Z-bbbbbbbb'
        next_run.mkdir()
        (next_run/'001-primary.jsonl').write_text(json.dumps(self.events[1])+'\n')
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(runner.inspect_run(first.name),0)
            self.assertEqual(runner.inspect_run(),2)
        self.assertIn('INCOMPLETE',output.getvalue())
        with self.assertRaises(ValueError):
            runner.inspect_run('../'+first.name)
