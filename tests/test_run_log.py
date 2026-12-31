"""Integration with a throwaway command. No sudo, libvirt or network changes."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import run_log


class DevelopmentLogs(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.logs=self.root/'build/logs'
        self.logs.mkdir(mode=0o700,parents=True)
        self.pointer=self.logs/'latest-dev.log'
        self.enterContext(patch.object(run_log,'LOGS',self.logs))
        self.boot=self.enterContext(patch.object(run_log,'boot_tag',return_value='123456789abc'))

    def view(self,*args,rc=0):
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            result=run_log.show_logs(list(args))
        self.assertEqual(result,rc,err.getvalue())
        return out.getvalue()+err.getvalue()

    def fake_log(self,number,action='--dev',text=''):
        stamp=f'2021-01-01T10:00:00.{number:03d}+00:00'
        path=self.logs/f'20210101T100000Z-{number:08d}.log'
        path.write_text(f'{stamp} +0.000s BEGIN install.sh {action} debug=True pid=999 stdin_tty=True\n'
                        +''.join(f'{stamp} +1.000s {row}\n' for row in text.splitlines()))
        path.chmod(0o600)
        return path

    def test_dev_pointer_survives_diagnostics_and_cli_does_not_log_log_viewer(self):
        shutil.copy(ROOT/'netvm',self.root)
        scripts=self.root/'scripts'
        scripts.mkdir()
        # These throwaway commands never collect a real diagnostic snapshot.
        src=(ROOT/'scripts/run_log.py').read_text().replace('return snapshot(log,phase)','return ["stub"], []')
        logger=scripts/'run_log.py'
        logger.write_text(src)
        script=self.root/'install.sh'
        script.write_text('echo "TASK [freebsd_gateway : Bootstrap pkg] *********"\nexit 31\n')
        def launch(action):
            return subprocess.run([sys.executable,'-I',logger,script,action],capture_output=True,timeout=10)
        self.assertEqual(launch('--dev').returncode,31)
        dev=self.pointer.resolve(strict=True)
        self.assertEqual(launch('--diagnostics').returncode,0)
        self.assertEqual(dev,self.pointer.resolve(strict=True))
        self.assertNotEqual(dev,(self.logs/'latest.log').resolve(strict=True))
        before=set(self.logs.iterdir())
        result=subprocess.run([self.root/'netvm','logs','--dev'],text=True,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('RESULT rc=31 TASK [freebsd_gateway : Bootstrap pkg]',result.stdout)
        self.assertNotIn('***',result.stdout)
        self.assertNotIn('--diagnostics',result.stdout)
        self.assertEqual(before,set(self.logs.iterdir()))

    def test_legacy_search_uses_begin_time_and_shows_only_last_running(self):
        self.fake_log(100,text='OUT old-run')
        wanted=self.fake_log(200,text='OUT TASK [freebsd_gateway : Bootstrap pkg] ********\n'
                                      'RUNNING pid=1\nRUNNING pid=2\nOUT password=hidden\n')
        self.fake_log(300,'--diagnostics',text='OUT not-dev')
        self.fake_log(400,'--dev-extra',text='OUT not-dev')
        with patch.object(Path,'open',return_value=StringIO('cpu 1 2 3\nbtime 1700000000\n')):
            result=self.view('--dev')
        self.assertIn(str(wanted),result)
        self.assertIn('По времени начала',result)
        self.assertIn('TASK [freebsd_gateway : Bootstrap pkg]',result)
        self.assertIn(' RUNNING pid=2',result)
        self.assertEqual(result.count(' RUNNING '),1)
        for value in ('old-run','not-dev','***','hidden'):
            self.assertNotIn(value,result)
        self.assertFalse(os.path.lexists(self.pointer))

    def test_log_checkpoints_survive_without_finish(self):
        log=run_log.Journal(self.logs)
        self.addCleanup(log.stream.close)
        with patch.object(os,'fsync',wraps=os.fsync) as sync:
            log.begin('install.sh','--start','debug=True')
            log.write('OUT','[STEP] Проверка диска')
            log.write('OUT','Обычный вывод')
            log.write('ERR','[FAIL] Ошибка диска')
            self.assertEqual(sync.call_count,3)
            sync.assert_called_with(log.stream.fileno())
        self.assertIn('[FAIL] Ошибка диска',log.path.read_text())

    def test_task_heartbeat_and_prior_boot_without_end(self):
        log=run_log.Journal(self.logs)
        try:
            log.begin('install.sh','--dev','debug=True')
            log.write('OUT','[STEP] Ansible')
            log.write('OUT','TASK [freebsd_gateway : Bootstrap pkg] ********')
            log.write('RUNNING','pid=35')
            log.write('OUT','not a real END rc=0')
        finally:
            log.stream.close()
        current=self.view('--dev')
        self.assertIn('Команда ещё выполняется либо была прервана',current)
        self.assertRegex(current,r'RUNNING pid=35 stage_seconds=\d+\.\d TASK \[freebsd_gateway : Bootstrap pkg\]')
        self.boot.return_value='fedcba654321'
        previous=self.view('--dev')
        self.assertIn('другой загрузке',previous)
        self.assertNotIn('ещё выполняется',previous)

    def test_dev_fallback_and_pointer_refuse_unsafe_files(self):
        target=self.root/'private'
        target.write_text('must-never-display')
        (self.logs/'20210101T100000Z-00000001.log').symlink_to(target)
        self.fake_log(2,text='OUT must-never-display').chmod(0o644)
        linked=self.fake_log(3,text='OUT must-never-display')
        os.link(linked,self.root/'second')
        os.mkfifo(self.logs/'20210101T100000Z-00000004.log',0o600)
        self.assertNotIn('must-never-display',self.view('--dev',rc=1))
        self.fake_log(5,text='OUT unexpected-fallback')
        other=self.fake_log(6,'--diagnostics',text='OUT must-never-display')
        for name in ('../../private',other.name,'20210101T100000Z-00000001.log',
                     '20210101T100000Z-00000002.log',linked.name,'20210101T100000Z-00000009.log'):
            self.pointer.symlink_to(name)
            result=self.view('--dev',rc=1)
            self.assertNotIn('must-never-display',result)
            self.assertNotIn('unexpected-fallback',result)
            self.pointer.unlink()
        self.view('--dev','--failed',rc=2)

    def test_periodic_notice_never_repeats_raw_task_or_journal_entry(self):
        # 280.001 - 220.001 rounds just below 60 on a floating-point clock.
        with patch.object(run_log.time,'monotonic',return_value=160.001) as clock, redirect_stderr(StringIO()) as err:
            log=run_log.Journal(self.logs)
            self.addCleanup(log.stream.close)
            log.write('OUT','TASK [freebsd_gateway : mock-output] *******')
            for elapsed in (30,60,90,120):
                clock.return_value=log.stage_time+elapsed
                log.write('RUNNING','pid=123')
                log.task_progress()
                self.assertEqual(err.getvalue().count('[INFO]'),elapsed//60)
        self.assertIn('прошло 120 с.',err.getvalue())
        self.assertNotIn('mock-output',err.getvalue())
        self.assertEqual(log.path.read_text().count(' RUNNING '),4)

    def test_sudo_wait_cannot_be_obscured_by_previous_task(self):
        log=run_log.Journal(self.logs)
        self.addCleanup(log.stream.close)
        log.write('OUT','TASK [freebsd_gateway : Настройка rc.conf] ******')
        log.write('OUT','PLAY RECAP *****************************')
        with redirect_stderr(StringIO()) as err,patch.object(run_log.time,'monotonic') as clock:
            clock.return_value=log.stage_time+90
            log.task_progress()
            log.write('ERR','[STEP] Проверка стека через sudo')
            clock.return_value+=180
            log.task_progress()
            log.write('ERR',run_log.clean('sudo: timed out reading password'))
            log.finish(1)
        self.assertEqual(err.getvalue(),'')
        self.assertIn('RESULT rc=1 [STEP] Проверка стека через sudo [FAIL] sudo не дождался',log.path.read_text())
        self.assertIn('[WARN]',run_log.clean('sudo: a password is required'))
        self.assertNotIn('private',run_log.clean('sudo: timed out reading password private'))
        self.assertNotIn('private',run_log.clean('sudo: a password is required private'))

    def test_completed_audit_shows_proxy_result(self):
        log=run_log.Journal(self.logs)
        log.begin('status_audit.sh','--dev','debug=True')
        log.write('OUT','OK: Development, SOCKS доступен')
        log.finish(0)
        self.assertIn('OK: Development, SOCKS доступен',self.view())

    def test_openbsd_diagnosis_survives_arp_timeout(self):
        log=run_log.Journal(self.logs)
        log.begin('netvm','parallel start','debug=True')
        log.write('OUT','[BOOT] sys-openbsd — запрошена проверка fsck')
        log.write('OUT','[BOOT] sys-openbsd — password=private')
        for _ in range(32):
            log.write('OUT','[WAIT] ARP')
        log.write('ERR','[FAIL] Нет ответа ARP')
        log.finish(1)
        for args in ((),('--failed',)):
            summary=self.view(*args)
            self.assertIn('запрошена проверка fsck',summary)
            self.assertIn('Нет ответа ARP',summary)
            self.assertNotIn('private',summary)

    def test_wait_loop_does_not_evict_dns_or_node_observations(self):
        log=run_log.Journal(self.logs)
        log.begin('netvm','parallel start','debug=True')
        log.write('OUT','[NODE] gateway-1')
        log.write('OUT','[DNS] no response')
        for i in range(50):
            log.write('OUT',f'[WAIT] retry {i}')
        log.finish(0)
        summary=self.view()
        self.assertIn('[DNS] no response',summary)
        self.assertIn('[NODE] gateway-1',summary)
        self.assertIn('[WAIT] retry 49',summary)
        self.assertEqual(summary.count('[WAIT]'),1)

    def test_summary_colors_only_after_cleaning(self):
        log=run_log.Journal(self.logs)
        log.begin('install.sh','--wifi','debug=True')
        log.write('OUT','[WIFI] wlan0 assoc timed out')
        log.write('OUT','[WARN] password=private')
        log.write('ERR','[FAIL] Нет связи')
        log.finish(1)
        before=log.path.read_bytes()
        with patch.dict(os.environ,NETVM_COLOR='never'):
            plain=self.view('--failed')
        with patch.dict(os.environ,NETVM_COLOR='always'):
            colored=self.view('--failed')
        self.assertIn('\033[1;31m[WIFI] wlan0 assoc timed out\033[0m',colored)
        self.assertIn('\033[1;31mEND\033[0m rc=1',colored)
        self.assertNotIn('private',colored)
        self.assertEqual(run_log.ANSI.sub('',colored),plain)
        self.assertEqual(log.path.read_bytes(),before)


class Logging(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/'scripts').mkdir()
        shutil.copy(ROOT/'scripts/run_log.py',self.root/'scripts')
        self.logs=self.root/'build/logs'
        self.script=self.root/'install.sh'
        self.script.write_text('''#!/bin/bash
read -r answer
echo "ready"
echo "PSK=private-pass" >&2
echo '-----BEGIN OPENSSH PRIVATE KEY-----'
echo 'private-content'
echo '-----END OPENSSH PRIVATE KEY-----'
printf 'done' >&2
exit "${EXIT:-0}"
''')

    def invoke(self,*args,code=0):
        return subprocess.run([sys.executable,'-I',self.root/'scripts/run_log.py',self.script,*args],
                              env={'PATH':'/usr/bin:/bin','EXIT':str(code),'OTHER':'env-private'},
                              input='stdin-private\n',text=True,capture_output=True,timeout=12)

    def test_failure_and_latest(self):
        output=self.invoke('--check-tools','arg-private',code=42)
        self.assertEqual(output.returncode,42)
        self.assertIn('ready',output.stdout)
        self.assertIn('private-pass',output.stderr)
        failed=(self.logs/'last-failed.log').resolve(strict=True)
        text=failed.read_text()
        self.assertIn('OUT ready',text)
        self.assertIn('ERR done',text)
        self.assertIn('END rc=42',text)
        for value in ('arg-private','env-private','stdin-private','private-pass','private-content'):
            self.assertNotIn(value,text)
        self.assertEqual(self.logs.stat().st_mode & 0o777,0o700)
        self.assertEqual(failed.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.invoke('--check-tools').returncode,0)
        self.assertNotEqual(failed,(self.logs/'latest.log').resolve())
        self.assertEqual(failed,(self.logs/'last-failed.log').resolve())

    def test_console_plan_and_debug(self):
        for action in ('--diagnose-freebsd','--apply-infra','--replace-freebsd'):
            result=self.invoke('--debug',action)
            self.assertEqual(result.returncode,0)
            self.assertIn('ready',result.stdout)
            text=(self.logs/'latest.log').read_text()
            self.assertIn('BEFORE OS=',text)
            self.assertIn('AFTER OS=',text)
            self.assertNotIn('OUT ready',text)
            self.assertNotIn('private-content',text)

    def test_no_log_cannot_block_recovery(self):
        self.script=self.script.rename(self.root/'disable_gateway.sh')
        self.logs.mkdir(parents=True,mode=0o700)
        self.logs.chmod(0o755)
        result=self.invoke(code=29)
        self.assertEqual(result.returncode,29)
        self.assertIn('ready',result.stdout)
        self.assertFalse(list(self.logs.iterdir()))

    def test_redact(self):
        for raw in ('SSID=x','custom_ssid=x','wifi_psk=x','password: x','https://user:x@localhost',
                    'Authorization: Basic x', 'ssh-ed25519 x', 'https://localhost/?key=x'):
            self.assertNotIn('x',run_log.clean(raw))
        self.assertEqual(run_log.clean('aa:bb:cc:dd:ee:ff'),'<mac>')

    def test_diagnostics_only(self):
        result=self.invoke('--diagnostics',code=18)
        self.assertEqual(result.returncode,0)
        self.assertNotIn('ready',result.stdout)
        self.assertIn('BEFORE OS=',(self.logs/'latest.log').read_text())

    def test_interactive_terminal_preserved(self):
        import pty
        master,slave=pty.openpty()
        try:
            self.script.write_text('test -t 0 || exit 98\nread -r word\ntest "$word" = "user-input"\n')
            os.write(master,b'user-input\n')
            result=subprocess.run([sys.executable,'-I',self.root/'scripts/run_log.py',self.script,'--check-tools'],
                                  stdin=slave,capture_output=True,timeout=10)
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(result.returncode,0)
        text=(self.logs/'latest.log').read_text()
        self.assertIn('stdin_tty=True',text)
        self.assertNotIn('user-input',text)

    def test_bounded_output(self):
        from unittest.mock import patch
        with patch.object(run_log,'LIMIT',256):
            log=run_log.Journal(self.logs)
            try:
                for _ in range(50):
                    log.write('OUT','progress')
                log.write('END','rc=9')
            finally:
                log.stream.close()
        text=log.path.read_text()
        self.assertEqual(text.count('[LIMIT]'),1)
        self.assertIn('END rc=9',text)

    def test_debug_changes_observed(self):
        result=self.invoke('--debug','--check-tools')
        self.assertEqual(result.returncode,0)
        self.assertIn(' DIFF ',(self.logs/'latest.log').read_text())

    def test_limit_preserves_errors_snapshot_and_stage(self):
        from unittest.mock import patch
        with patch.object(run_log,'LIMIT',128):
            log=run_log.Journal(self.logs)
            log.write('OUT','[STEP] Initial check')
            for n in range(100):
                log.write('OUT','noise '+str(n))
            log.write('ERR','[FAIL] mock failure')
            log.write('OUT','[STEP] next check')
            for n in range(25):
                log.write('OUT','line '+str(n))
            log.write('AFTER','Verified snapshot')
            log.finish(46)
        data = log.path.read_text()
        self.assertIn('[LIMIT]',data)
        self.assertNotIn('noise 50',data)
        self.assertIn('line 24',data)
        self.assertIn('AFTER Verified snapshot',data)
        self.assertIn('RESULT rc=46 [STEP] Initial check [FAIL] mock failure',data)
        self.assertTrue(data.endswith('END rc=46\n'))

    def test_summary_does_not_replace_pointers_or_disclose_arbitrary_files(self):
        shutil.copy(ROOT/'netvm',self.root)
        def view(*args):
            return subprocess.run([self.root/'netvm','logs',*args],capture_output=True,text=True,timeout=10)
        self.invoke('--check-tools',code=27)
        self.invoke('--check-tools')
        original=set(self.logs.iterdir())
        for opts,rc in (((),0),(('--failed',),27)):
            result=view(*opts)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('END rc='+str(rc),result.stdout)
            self.assertNotIn('private-content',result.stdout)
        self.assertEqual(original,set(self.logs.iterdir()))
        latest=self.logs/'latest.log'
        path=latest.resolve()
        path.chmod(0o644)
        self.assertNotEqual(view().returncode,0)
        path.unlink()
        (self.root/'forbidden').write_text('must-never-display')
        path.symlink_to(self.root/'forbidden')
        self.assertNotEqual(view().returncode,0)
        latest.unlink()
        latest.symlink_to('../../forbidden')
        result=view()
        self.assertNotEqual(result.returncode,0)
        self.assertNotIn('must-never-display',result.stdout+result.stderr)

    def test_private_freebsd_report_cannot_reuse_old_success(self):
        import review_freebsd as review
        shutil.copy(ROOT/'install.sh',self.root)
        for name in ('firewall_os.py','locations.py','state_file.py'):
            shutil.copy(ROOT/'scripts'/name,self.root/'scripts')
        helper=self.root/'scripts/review_freebsd.py'
        def attempt(code):
            helper.write_text(f'print("private report {code}")\nraise SystemExit({code})\n')
            return subprocess.run([self.script,'--review-freebsd'],capture_output=True,text=True,timeout=10)
        build=self.root/'build'
        self.assertEqual(attempt(0).returncode,0)
        self.assertIn('private report 0',review.report(build,'review'))
        self.assertEqual(attempt(21).returncode,21)
        with self.assertRaises(ValueError):
            review.report(build,'review')
        self.assertIn('private report 21',review.report(build,'review',success=False))
        latest=(build/'review-freebsd.latest').resolve()
        data=(self.logs/'last-failed.log').read_text()
        self.assertEqual(latest.stat().st_mode & 0o777,0o600)
        self.assertIn('REPORT build/'+latest.name,data)
        self.assertIn('END rc=21',data)
        self.assertNotIn('private report',data)
        self.assertIn('private report 0',(build/'review-freebsd.log').read_text())
        self.assertEqual(attempt(0).returncode,0)
        self.assertIn('private report 0',review.report(build,'review'))

    def test_transition_identifiers_hidden(self):
        value='a0123456789fedcb'*2
        for line in ('netvm-rollback-'+value+'.timer','output_'+value,'--rehearse '+value):
            self.assertNotIn(value,run_log.clean(line))
