"""Real-stand review with a fake clock and no guest, systemd or network access."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import guest_watch
import host_watch
import stand_watch as watch

WHEN = 1_800_000_000
RUN = '20250101T120000Z-example1.log'
TIME = '2025-01-01T12:00:00.000+00:00 +0.006s '
DATA = dict(journal='ok',proxy='nonroot',lines=20,errors={'dns':0})


class LaunchEvidence(unittest.TestCase):
    def test_reclassify_retained_all_without_mutating_previous_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/RUN
            path.write_text(TIME+'BEGIN netvm parallel status --all debug=False\n'+TIME+
                            'OUT [OK] HTTPS\n'+TIME+'END rc=0\n')
            path.chmod(0o600)
            saved = {RUN:dict(role='gateway-2',rc=0)}
            with patch.object(watch.run_log,'LOGS',Path(tmp)):
                self.assertEqual(watch.recent_runs(saved)[RUN]['role'],'all')
                self.assertEqual(saved[RUN]['role'],'gateway-2')
                path.unlink()
                self.assertEqual(watch.recent_runs(saved),saved)

    def test_only_safe_labels_and_all(self):
        rows = [TIME+'BEGIN netvm parallel status --all debug=False',
                TIME+'OUT [NODE] sys-openbsd (openbsd) socks',
                TIME+'OUT [NODE] sys-netbsd (netbsd) socks',
                TIME+'ERR [WARN] sensitive SOCKS status 97', TIME+'END rc=0']
        self.assertEqual(watch.summarize(rows),dict(action='netvm parallel status',role='all',
                                                      alerts=['proxy'],rc=0))
        self.assertIsNone(watch.summarize(rows[:-1]+[TIME+'OUT fake END rc=0'])['rc'])
        self.assertIsNone(watch.summarize([rows[0],rows[-1]]))

    def test_failure_after_boot_without_node_flag(self):
        rows = [TIME+'BEGIN netvm parallel start debug=False',
                TIME+'OUT [WAIT] Ожидание сети и SSH sys-openbsd',TIME+'ERR [FAIL] fsck',TIME+'END rc=1']
        self.assertEqual(watch.summarize(rows),dict(action='netvm parallel start',role='gateway-1',
                                                      alerts=['disk'],rc=1))


class Observer(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.home/'build/watch'
        self.enterContext(patch.object(watch,'FOLDER',self.folder))
        self.enterContext(patch.object(watch,'STATE',self.folder/'latest.json'))
        self.enterContext(patch.object(watch.run_log,'boot_tag',return_value='boot-a'))
        self.enterContext(patch.object(watch.time,'time',return_value=WHEN))
        self.launches = self.enterContext(patch.object(watch,'launches',return_value=({},0)))
        self.host = self.enterContext(patch.object(host_watch,'collect',return_value=dict(counts={},roles={},gaps={})))
        self.domains = self.enterContext(patch.object(watch,'domains',return_value={'primary':'active'}))
        self.guest = self.enterContext(patch.object(guest_watch,'collect',return_value=DATA))
        self.guard = self.enterContext(patch.object(watch,'guard'))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_idle_no_ssh_and_user_permissions(self):
        self.domains.return_value={'primary':'inactive','uplink':'inactive'}
        watch.prepare()
        self.assertEqual(watch.watch(True),0)
        self.guest.assert_not_called()
        self.guard.assert_not_called()
        self.assertEqual(watch.STATE.stat().st_mode & 0o777,0o600)
        self.assertEqual(watch.show(watch.read()),0)

    def test_poll_local_every_minute_ssh_every_five(self):
        data = {}
        for i in range(6):
            data = watch.sample(data,WHEN+60*i)
            self.assertEqual(data['sampled']['primary'],WHEN+300*(i//5))
        self.assertEqual(self.guest.call_count,2)
        self.assertEqual(self.host.call_count,6)
        self.assertEqual(len(data['history']),1)
        self.host.assert_called_with(WHEN+240,WHEN+300)
        self.host.return_value['roles']={'primary':{'start':1}}
        watch.sample(data,WHEN+360)
        self.assertEqual(self.guest.call_count,3)

    def test_boot_gap_and_lost_guard_preserved(self):
        self.domains.return_value={'uplink':'active'}
        self.guest.side_effect=ValueError('guest SSH secret')
        self.guard.side_effect=ValueError('sensitive controller')
        sample = watch.sample({},WHEN)
        self.assertEqual(watch.show(sample),2)
        self.assertNotIn('secret',json.dumps(sample))
        self.assertNotIn('sensitive',json.dumps(sample))
        with patch.object(watch.run_log,'boot_tag',return_value='boot-b'):
            later = watch.sample(sample,WHEN+90000)
        last = later['history'][-1]['data']
        self.assertIn('sleep-guard-unconfirmed',last['issues'])
        self.assertTrue({'boot','interval','history-truncated','uplink:unavailable'}<=set(last['gaps']))
        self.assertEqual(len(later['history']),2)

    def test_unavailable_source_never_becomes_success(self):
        self.domains.side_effect=OSError()
        self.host.side_effect=ValueError()
        sample = watch.sample({},WHEN)
        self.guest.assert_not_called()
        self.assertEqual(watch.show(sample),2)
        self.assertEqual(watch.show(watch.sample(sample,WHEN+60)),2)

    def test_old_report_and_new_host_incident(self):
        self.host.return_value['counts']['hardware_sync_flood']=1
        sample = watch.sample({},WHEN)
        self.assertEqual(watch.show(sample),1)
        with patch.object(watch.time,'time',return_value=WHEN+181):
            self.assertEqual(watch.show(sample),2)

    def test_incomplete_run_then_completion(self):
        self.launches.return_value=({RUN:dict(rc=None,alerts=[])},0)
        sample = watch.sample({},WHEN)
        self.assertEqual(watch.show(sample),1)
        self.launches.return_value=({RUN:dict(rc=0,alerts=[])},0)
        self.assertEqual(watch.sample(sample,WHEN+60)['runs'][RUN]['rc'],0)

    def test_only_user_unit_no_privileges(self):
        watch.prepare()
        with patch.object(watch.sp,'run') as ctl:
            watch.service(True)
            for args in ctl.call_args_list:
                self.assertEqual(args.args[0][:2],['systemctl','--user'])
            path = watch.FOLDER/watch.UNIT
            self.assertIn('NoNewPrivileges=yes',path.read_text())
            self.assertNotIn('sudo',path.read_text())
            path.write_text('different')
            with self.assertRaises(ValueError):
                watch.service(True)
