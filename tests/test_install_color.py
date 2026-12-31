"""Exercise install.sh output on local pipes and a pseudo-terminal only."""
import errno
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
ANSI = re.compile(rb'\x1b\[([0-9;]*)m')
TAGS = (b'[LOG]',b'[STEP]',b'[OK]',b'[WARN]',b'[FAIL]')


class InstallColor(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.latest = root/'build/logs/latest.log'
        logger = root/'scripts/run_log.py'
        logger.parent.mkdir()
        # A nonzero exit normally triggers an AFTER snapshot, even for --check-tools.
        source = (ROOT/'scripts/run_log.py').read_text()
        self.assertIn('return snapshot(log,phase)',source)
        logger.write_text(source.replace('return snapshot(log,phase)','return [], []'))
        script = root/'install.sh'
        script.write_text('''#!/bin/bash
set -eu
[[ $1 == --check-tools ]]
if [[ -n ${PROMPT:-} ]]; then
    printf '[STEP] continue? ' >&2
    read -r answer
    [[ $answer == synthetic-input ]]
    printf '\\n' >&2
fi
echo '[STEP] checking'
echo '[OK] passed'
echo '[WARN] notice' >&2
echo 'password=synthetic-secret' >&2
echo '[FAIL] sample failure' >&2
exit "$EXIT"
''')
        self.command = [sys.executable,'-I','-B',logger,script,'--check-tools']
        self.env = dict(PATH='/usr/bin:/bin',TERM='xterm-256color',EXIT='23')

    def check_result(self,output,rc,color):
        self.assertEqual(rc,int(self.env['EXIT']),output)
        if not color:
            self.assertNotIn(b'\x1b',output)
        styles = {}
        for tag in TAGS:
            self.assertIn(tag,ANSI.sub(b'',output))
            if color:
                match = re.search(rb'\x1b\[([1-9][0-9;]*)m'+re.escape(tag)+rb'\x1b\[0m',output)
                self.assertIsNotNone(match,(tag,output))
                styles[tag] = match[1]
        if color:
            self.assertEqual(len({styles[tag] for tag in (b'[OK]',b'[WARN]',b'[FAIL]')}),3)
        journal = self.latest.read_bytes()
        self.assertIn(b'OUT [OK] passed',journal)
        self.assertIn(b'ERR [FAIL] sample failure',journal)
        self.assertIn('ERR [скрыта чувствительная строка]'.encode(),journal)
        self.assertIn(f'END rc={rc}'.encode(),journal)
        for forbidden in (b'\x1b',b'synthetic-secret',b'synthetic-input'):
            self.assertNotIn(forbidden,journal)

    def test_pipe_default_and_forced_color(self):
        for mode,expected in ((None,False),('always',True),('never',False)):
            with self.subTest(mode=mode):
                env = dict(self.env,NETVM_COLOR=mode) if mode else self.env
                proc = subprocess.run(self.command,capture_output=True,env=env,timeout=8)
                self.check_result(proc.stdout+proc.stderr,proc.returncode,expected)

    def read_master(self,master,until=None):
        deadline = time.monotonic()+5
        data = bytearray()
        while until is None or until not in data:
            remaining = max(0,deadline-time.monotonic())
            self.assertTrue(select.select([master],[],[],remaining)[0],'Terminal output stalled')
            try:
                chunk = os.read(master.fileno(),4096)
            except OSError as error:
                if error.errno!=errno.EIO:
                    raise
                break
            if not chunk:
                break
            data.extend(chunk)
        if until:
            self.assertIn(until,data)
        return bytes(data)

    def terminal(self,color,**opts):
        try:
            master,slave = os.openpty()
        except PermissionError as error:
            self.skipTest(f'Pseudo-terminal unavailable: {error}')
        with os.fdopen(master,'rb') as terminal,os.fdopen(slave,'wb') as writer:
            with subprocess.Popen(self.command,env={**self.env,**opts},stdin=subprocess.PIPE,
                                  stdout=writer,stderr=writer) as proc:
                writer.close()
                before = self.read_master(terminal,b'continue? ') if opts.get('PROMPT') else b''
                proc.communicate(input=b'synthetic-input\n',timeout=8)
                self.check_result(before+self.read_master(terminal),proc.returncode,color)

    def test_terminal_auto_and_disabling_color(self):
        self.terminal(True)
        for opts in ({'NO_COLOR':'1'},{'TERM':'dumb'},{'NETVM_COLOR':'never'}):
            with self.subTest(opts=opts):
                self.terminal(False,**opts)

    def test_terminal_forwards_prompt_before_reading_answer(self):
        self.env['EXIT'] = '0'
        self.terminal(True,PROMPT='1')
