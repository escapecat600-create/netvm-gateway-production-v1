"""Passive OpenBSD serial diagnostics. No guest or real console needed."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_boot as boot


class BootMarkers(unittest.TestCase):
    def capture(self,chunks):
        state = boot.BootMarkers()
        with redirect_stdout(StringIO()) as output,redirect_stderr(StringIO()) as errors:
            for chunk in chunks:
                state.feed(chunk)
                self.assertLessEqual(len(state.tail),boot.TAIL_BYTES)
        self.assertEqual(errors.getvalue(),'')
        return state,output.getvalue().splitlines()

    def test_every_marker_across_every_split_only_once(self):
        for token,label in boot.MARKERS:
            for split in range(len(token)+1):
                with self.subTest(token=token,split=split):
                    state,lines = self.capture([b'private\xff\x1b[2J'+token[:split].upper(),
                                                token[split:]+b' private\n',token])
                    self.assertEqual(lines,['[BOOT] sys-openbsd — '+label])
                    self.assertFalse(state.needs_fsck())

    def test_real_boot_sequence_in_one_read_or_byte_at_a_time(self):
        data = (b'Automatic boot in progress: starting file system checks.\r\n'
                b'starting network\r\nreordering: hidden\n'
                b'starting early daemons: syslogd.\nstarting RPC daemons:.\n'
                b'creating runtime link editor directory cache.\npreserving editor files.\n'
                b'starting network daemons: sshd.\nstarting package daemons: netvmproxy.\n'
                b'starting local daemons: cron.\nprivate login: ')
        state,lines = self.capture([data])
        self.assertFalse(state.needs_fsck())
        self.assertEqual(len(lines),11)
        self.assertEqual(lines[0],'[BOOT] sys-openbsd — началась автоматическая проверка файловых систем')
        self.assertEqual(lines[1],'[BOOT] sys-openbsd — запуск сети')
        self.assertEqual(lines[-1],'[BOOT] sys-openbsd — приглашение входа')
        self.assertEqual(self.capture(bytes([b]) for b in data)[1],lines)

    def test_daemons_do_not_imply_a_separate_network_marker(self):
        state,lines = self.capture([b'starting network',b' daemons: sshd(failed)\n'])
        self.assertEqual(lines,['[BOOT] sys-openbsd — запуск сетевых служб',
                                '[BOOT] sys-openbsd — сбой запуска sshd'])
        self.assertFalse(state.needs_fsck())

    def test_guest_faults_only_emit_fixed_labels_in_observed_order(self):
        state,lines = self.capture([
            b'\x1b[31mgetty repeating too quickly on port PRIVATE, sleeping\r\n',
            b'Floating point excep',b'tion (core dumped)\r\nchown: user is invalid: root\n'
            b'usage: /etc/rc.d/sshd [-d | -q] PRIVATE\r\nFloating point exception\x00',
        ])
        self.assertEqual(lines,['[BOOT] sys-openbsd — слишком частые перезапуски getty',
                                '[BOOT] sys-openbsd — ошибка процесса SIGFPE',
                                '[BOOT] sys-openbsd — не удалось найти пользователя root',
                                '[BOOT] sys-openbsd — сценарий запуска sshd вывел справку'])
        self.assertFalse(state.needs_fsck())

    def test_only_the_full_manual_fsck_prompt_requests_interruption(self):
        checks = [b'Automatic boot in progress: starting file system checks.\r\n',
                  b'UNEXPECTED INCONSISTENCY, RUN fsck\r\n',
                  b'Automatic file system check failed; help!\r\n']
        self.assertFalse(self.capture(checks)[0].needs_fsck())
        self.assertTrue(self.capture(checks+[b'Enter pathname of shell or RETURN for sh: '])[0].needs_fsck())

    def test_unrecognized_bytes_are_silent(self):
        state,lines = self.capture([b'host secret \xff\x1b[2J\r\n',b'x'*8192,b'fake [BOOT] entry'])
        self.assertFalse(state.needs_fsck())
        self.assertEqual(lines,[])
