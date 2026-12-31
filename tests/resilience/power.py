"""Pause and interrupt a disposable QEMU process from outside the guest. No networking, host power operations or libvirt."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import subprocess as sp
import tempfile
import time
import unittest
from resilience import parent_watch

BUILD = Path(__file__).resolve().parents[2] / 'build'
# Only injected as PID 1 into the *copy*. The host never runs this shell.
INIT = r"""#!/bin/sh
set -eu
exec </dev/ttyS0 >/dev/ttyS0 2>&1
test "$$" = 1
grep -qw netvm_lab /proc/cmdline
mount -o remount,rw /
cd /
check() {
    test "$(cat /lab-commit)" = '@nonce@'
    sha256sum -c /lab-hashes >/dev/null
    test -x /usr/sbin/sshd
    test -x /usr/local/sbin/netvm-wifi
}
if grep -qw lab_verify /proc/cmdline; then
    check
    echo LAB_RECOVERED
else
    test ! -e /lab-commit
    sha256sum /usr/local/sbin/netvm-wifi /usr/sbin/sshd > /lab-hashes
    echo '@nonce@' >/lab-commit
    sync
    check
    echo LAB_COMMIT
    if grep -qw lab_write /proc/cmdline; then
        i=0
        while [ "$i" -lt 40 ]; do
            dd if=/dev/zero of=/lab-inflight bs=64k count=16 2>/dev/null
            i=$((i + 1))
            echo LAB_WRITE_$i
            sleep 0.05
        done
        check
        echo LAB_WRITTEN
    fi
fi
sync
mount -o remount,ro /
echo LAB_CLEAN
poweroff -f
"""


def run(folder, *cmd):
    return sp.run(cmd, cwd=folder, stdin=sp.DEVNULL, capture_output=True,
                  timeout=90, check=True).stdout


def prepare(folder):
    build = (BUILD / 'sys-net-selected').read_text().strip()
    if not re.fullmatch('[a-f0-9]{64}', build):
        raise ValueError('Не выбрана локальная сборка Alpine')
    stage = BUILD / 'sys-net-stages' / build
    source = stage / 'sys-net.qcow2'
    if source.resolve(strict=True) != source or not source.is_file():
        raise ValueError('Нужен обычный файл сборки')
    checksum, name = (stage / 'checksums').read_text().splitlines()[0].split()
    if name != source.name or not re.fullmatch('[a-f0-9]{64}', checksum):
        raise ValueError('Проверьте checksums сборки')
    # Never attach the staged image. Validate the private copy before conversion.
    tmp = folder / 'source.qcow2'
    shutil.copyfile(source, tmp)
    with tmp.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != checksum:
            raise ValueError('Хеш копии Alpine не совпал')
    meta = json.loads(run(folder, 'qemu-img', 'info', '-f', 'qcow2', '--output=json', tmp))
    if (meta['virtual-size'] != 2**30 or meta.get('backing-filename') or meta.get('snapshots')
            or meta['format-specific']['data'].get('data-file')):
        raise ValueError('Нужна самостоятельная сборка Alpine 1 GiB')
    run(folder, 'qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', tmp, 'disk.raw')
    tmp.unlink()
    table = json.loads(run(folder, 'sfdisk', '--json', 'disk.raw'))['partitiontable']
    parts = table['partitions']
    if (table['label'] != 'gpt' or table['sectorsize'] != 512 or len(parts) != 3
            or parts[0]['start'] != 2048 or parts[2]['start'] != 245760 or parts[2]['name'] != '/'):
        raise ValueError('Неизвестная разметка выбранной сборки')
    for src, dst in [('vmlinuz-lts', 'kernel'), ('initramfs-lts', 'initrd')]:
        run(folder, 'mcopy', '-i', 'disk.raw@@1048576', '::' + src, dst)
    run(folder, 'dd', 'if=disk.raw', 'of=root.ext4', 'bs=1M', 'skip=120', 'status=none')
    (folder / 'disk.raw').unlink()
    run(folder, 'e2fsck', '-fn', 'root.ext4')


class Guest:
    """One private QEMU process. QMP and the serial console never leave the lab."""
    def __init__(self, folder, phase):
        self.console = folder / (phase + '.log')
        self.console.unlink(missing_ok=True)
        cmd = ['qemu-system-x86_64', '-machine', 'q35,accel=tcg', '-cpu', 'max',
               '-global', 'ICH9-LPC.disable_s3=1', '-global', 'ICH9-LPC.disable_s4=1',
               '-m', '512', '-smp', '1', '-no-user-config', '-nodefaults', '-no-reboot',
               '-nic', 'none', '-display', 'none', '-monitor', 'none', '-qmp', 'stdio',
               '-serial', 'file:' + self.console.name, '-kernel', 'kernel', '-initrd', 'initrd',
               '-drive', 'file=lab.qcow2,if=virtio,format=qcow2',
               '-append', 'root=/dev/vda modules=sd-mod,ext4 console=ttyS0,115200n8 '
                          'netvm_lab init=/netvm-probe loglevel=7 lab_' + phase]
        self.proc = sp.Popen(cmd, cwd=folder, stdin=sp.PIPE, stdout=sp.PIPE,
                             stderr=sp.DEVNULL, bufsize=0, preexec_fn=parent_watch())

    def qmp(self, command):
        self.proc.stdin.write(json.dumps({'execute': command}).encode() + b'\n')
        end = time.monotonic() + 10
        while (left := end - time.monotonic()) > 0 and select.select([self.proc.stdout], [], [], left)[0]:
            data = self.proc.stdout.readline()
            if not data:
                break
            msg = json.loads(data)
            if 'error' in msg:
                raise RuntimeError('QMP отклонил ' + command)
            if 'return' in msg:
                return msg['return']
        raise TimeoutError('Нет ответа QMP на ' + command)

    def until(self, marker, seconds=100, *, offset=0):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.console.exists():
                if self.console.stat().st_size > 2**20:
                    raise ValueError('Переполнение консоли')
                data = self.console.read_bytes()
                self.check_console(data)
                if marker in data[offset:]:
                    return data
            if self.proc.poll() is not None:
                break
            time.sleep(.05)
        raise AssertionError('Гость не подтвердил ' + marker.decode())

    @staticmethod
    def check_console(data):
        if b'Kernel panic' in data:
            raise AssertionError('Паника ядра гостя')
        if b'PM: suspend entry' in data or b'PM: hibernation: hibernation entry' in data:
            raise AssertionError('Обнаружен неожиданный переход самого гостя в сон')

    def pause(self):
        # Wait for the whole thread group to stop, with a bounded wait even
        # when a thread is stuck in kernel I/O. Only signal this child.
        self.proc.send_signal(signal.SIGSTOP)
        deadline = time.monotonic() + 10
        while self.proc.poll() is None and time.monotonic() < deadline:
            event = os.waitid(os.P_PID, self.proc.pid, os.WSTOPPED | os.WNOHANG)
            if event and event.si_code == os.CLD_STOPPED and event.si_status == signal.SIGSTOP:
                offset = self.console.stat().st_size
                time.sleep(1)
                if self.console.stat().st_size != offset:
                    raise AssertionError('Консоль меняется во время паузы')
                return offset
            time.sleep(.02)
        raise AssertionError('Остановка процесса QEMU не подтверждена')

    def resume(self):
        self.proc.send_signal(signal.SIGCONT)
        if self.qmp('query-status')['status'] != 'running':
            raise AssertionError('QEMU не возобновил исполнение')

    def cut(self):
        self.proc.kill()
        if self.proc.wait(timeout=10) != -signal.SIGKILL:
            raise RuntimeError('Прерывание QEMU не подтверждено')


@contextmanager
def boot(folder, phase):
    vm = Guest(folder, phase)
    try:
        vm.qmp('qmp_capabilities')
        yield vm
    finally:
        if vm.proc.poll() is None:
            vm.proc.kill()
        vm.proc.wait(timeout=10)
        vm.proc.stdin.close()
        vm.proc.stdout.close()


class Uplink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.geteuid():
            raise PermissionError('Запускайте лабораторию без root')
        temp = tempfile.TemporaryDirectory(prefix='resilience-alpine-', dir=BUILD)
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        if shutil.disk_usage(folder).free < 4 * 2**30:
            raise OSError('Нужно 4 GiB свободного места для временных копий')
        prepare(folder)

    def setUp(self):
        # A new marker and an independent writable disk per case.
        folder = self.folder
        probe = folder / 'probe'
        probe.write_text(INIT.replace('@nonce@', secrets.token_hex(16)))
        probe.chmod(0o755)
        shutil.copyfile(folder / 'root.ext4', folder / 'trial.ext4')
        run(folder, 'debugfs', '-w', '-R', 'write probe /netvm-probe', 'trial.ext4')
        self.assertEqual(run(folder, 'debugfs', '-R', 'cat /netvm-probe', 'trial.ext4'), probe.read_bytes())
        run(folder, 'qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', 'trial.ext4', 'lab.qcow2')
        (folder / 'trial.ext4').unlink()

    def container(self):
        result = json.loads(run(self.folder, 'qemu-img', 'check', '-f', 'qcow2',
                                '--output=json', 'lab.qcow2'))
        for field in ('check-errors', 'corruptions', 'leaks'):
            self.assertEqual(result.get(field, 0), 0, field)

    def finish(self, vm):
        vm.until(b'LAB_CLEAN', 20)
        # A remounted root and a successful ACPI power-off are independent.
        # Check the disk even if the guest stopped responding during S5.
        try:
            code = vm.proc.wait(timeout=18)
        except sp.TimeoutExpired:
            vm.cut()
            code = None
        self.container()
        run(self.folder, 'qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw', 'lab.qcow2', 'final.ext4')
        run(self.folder, 'e2fsck', '-fn', 'final.ext4')
        (self.folder / 'final.ext4').unlink()
        if code is None:
            panic = b'Kernel panic' in vm.console.read_bytes()
            self.fail(f'Данные и ext4 проверены, выключение не завершилось за 18 с, kernel panic={panic}')
        self.assertEqual(code, 0)
        vm.check_console(vm.console.read_bytes())

    def recover(self):
        self.container()
        with boot(self.folder, 'verify') as vm:
            vm.until(b'LAB_RECOVERED')
            self.finish(vm)

    def test_pause_during_boot(self):
        """Freeze the process while the guest kernel is starting."""
        with boot(self.folder, 'commit') as vm:
            vm.until(b'Linux version ')
            offset = vm.pause()
            vm.resume()
            vm.until(b'LAB_COMMIT', offset=offset)
            self.finish(vm)

    def test_repeated_pause_writing(self):
        """Each thaw must produce new writes, then a verified clean shutdown."""
        with boot(self.folder, 'write') as vm:
            vm.until(b'LAB_COMMIT')
            vm.until(b'LAB_WRITE_2', 10)
            for _ in range(3):
                offset = vm.pause()
                vm.resume()
                vm.until(b'LAB_WRITE_', 10, offset=offset)
            vm.until(b'LAB_WRITTEN', 30)
            self.finish(vm)

    def interrupt_writing(self, *, resume):
        with boot(self.folder, 'write') as vm:
            vm.until(b'LAB_COMMIT')
            vm.until(b'LAB_WRITE_2', 10)
            offset = vm.pause()
            if resume:
                vm.resume()
                vm.until(b'LAB_WRITE_', 10, offset=offset)
            vm.cut()
            vm.check_console(vm.console.read_bytes())
        self.recover()

    def test_cut_while_paused(self):
        """Process lost while frozen. Reboot the same disk and check committed data."""
        self.interrupt_writing(resume=False)

    def test_pause_resume_cut_writing(self):
        """Lose the process after the first confirmed write following a thaw."""
        self.interrupt_writing(resume=True)
