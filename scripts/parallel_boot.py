"""Optional, passive OpenBSD boot observation. Never copy serial output to a log."""
from contextlib import contextmanager
import os
import subprocess
from uuid import UUID


# Guest text is untrusted. Only these fixed labels may leave this module.
MARKERS = (
    (b'openbsd ', 'ядро OpenBSD'),
    (b'root on ', 'выбрано корневое устройство'),
    (b'automatic boot in progress: starting file system checks', 'началась автоматическая проверка файловых систем'),
    (b'checking filesystems', 'проверка файловых систем'),
    (b'automatic file system check failed', 'сбой автоматической проверки файловых систем'),
    (b'unexpected inconsistency', 'обнаружена несогласованность файловой системы'),
    (b'run fsck', 'запрошена проверка fsck'),
    (b'enter pathname of shell', 'гость ожидает выбора оболочки'),
    (b'panic:', 'сообщение о панике ядра'),
    # /etc/rc prints a second line beginning with "starting network" much later.
    (b'starting network\n', 'запуск сети'),
    (b'reordering:', 'перекомпоновка библиотек и программ'),
    (b'starting early daemons:', 'запуск ранних служб'),
    (b'starting rpc daemons:', 'запуск служб RPC'),
    (b'creating runtime link editor directory cache.', 'создание кэша динамического компоновщика'),
    (b'preserving editor files.', 'сохранение файлов редактора'),
    (b'starting network daemons:', 'запуск сетевых служб'),
    (b'starting package daemons:', 'запуск служб из пакетов'),
    (b'starting local daemons:', 'запуск локальных служб'),
    (b'floating point exception', 'ошибка процесса SIGFPE'),
    (b'user is invalid: root', 'не удалось найти пользователя root'),
    (b'usage: /etc/rc.d/sshd', 'сценарий запуска sshd вывел справку'),
    (b'sshd(failed)', 'сбой запуска sshd'),
    (b'getty repeating too quickly', 'слишком частые перезапуски getty'),
    (b'login:', 'приглашение входа'),
)
TAIL_BYTES = max(len(token) for token,_ in MARKERS)-1


class BootMarkers:
    def __init__(self):
        self.tail = b''
        self.remaining = dict(MARKERS)

    def feed(self,data):
        text = self.tail + data.lower().replace(b'\r',b'\n')
        # One read can cover several boot stages. Preserve their order.
        matches = [(index,token) for token in self.remaining if (index:=text.find(token))>=0]
        for _,token in sorted(matches):
            print('[BOOT] sys-openbsd — '+self.remaining.pop(token),flush=True)
        self.tail = text[-TAIL_BYTES:]

    def needs_fsck(self):
        return all(token not in self.remaining for token in
                   (b'unexpected inconsistency',b'run fsck',b'enter pathname of shell'))


@contextmanager
def watch(uid):
    """Keep the caller's terminal separate. No input, force, or resume."""
    master,slave = os.openpty()
    proc = None
    markers = BootMarkers()
    seen = False

    def read():
        nonlocal seen
        # Bound work even if a guest floods its serial port.
        for _ in range(16):
            try:
                chunk = os.read(master,8192)
            except OSError:
                break
            if not chunk:
                break
            seen = True
            markers.feed(chunk)
        return markers.needs_fsck()

    try:
        os.set_blocking(master,False)
        proc = subprocess.Popen(['sudo','-n','virsh','-c','qemu:///system','console',str(UUID(uid)),'--safe'],
                                stdin=slave,stdout=slave,stderr=subprocess.DEVNULL,close_fds=True)
        yield read
        read()
    finally:
        os.close(slave)
        os.close(master)
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if not seen or len(markers.remaining)==len(MARKERS):
                print('[BOOT] Нет подтверждённых признаков загрузки по последовательной консоли.',flush=True)
