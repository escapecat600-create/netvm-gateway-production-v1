"""Interlock Development operations with the root-owned transition journal."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

LOCK = Path('/run/netvm-transition.lock')
STATE = Path('/run/netvm-transition')
MARKERS = (Path('/run/netvm-gateway.enabled'), Path('/etc/netvm-gateway.enabled'))


def check_markers():
    for path in (*MARKERS, STATE/'pending', STATE/'restore'):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError(f'Требуется Development. Обнаружен {path}. Завершите восстановление сети.')


def check(bootstrap=False):
    check_markers()
    if bootstrap and not shutil.which('nft'):
        # The first package transaction installs nft. Never skip a previous transition.
        try:
            STATE.lstat()
        except FileNotFoundError:
            print('[INFO] nft отсутствует. Полная проверка фильтра после установки пакетов.')
            return
        raise ValueError('Найден каталог перехода, но nft недоступен')
    data = json.loads(subprocess.check_output(
        ['nft','-j','list','tables'],timeout=10,text=True))
    tables = data.get('nftables') if isinstance(data,dict) else None
    if not isinstance(tables,list) or not all(isinstance(item,dict) and len(item)==1 and
            (isinstance(item.get('metainfo'),dict) or isinstance(item.get('table'),dict)
             and isinstance(item['table'].get('name'),str) and item['table']['name'])
            for item in tables):
        raise ValueError('Не удалось проверить таблицы nft')
    if any(item.get('table',{}).get('name')=='netvm_guard' for item in tables):
        raise ValueError('Активен netvm_guard. Проверьте восстановление сети.')


def prepare_lock(path=None):
    # Never replace the inode under a running reader or expose journal data.
    path = LOCK if path is None else path
    flags = os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path,flags,0o600),'rb') as lock:
        # A writer can legitimately invoke another Development reader (for
        # example, the status check following a launch). Never change the
        # group under a writer or require a second lock for those readers.
        try:
            fcntl.flock(lock,fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            if path != LOCK:
                return
            raise
        check_markers()
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1 or info.st_size:
            raise ValueError(f'Небезопасный файл блокировки {path}')
        os.fchown(lock.fileno(),0,int(os.environ['SUDO_GID']))
        os.fchmod(lock.fileno(),0o640)


def privileged(action, *, noninteractive=False):
    flags = ['-n'] if noninteractive else []
    subprocess.run(['sudo',*flags,'python3','-I',str(Path(__file__).resolve()),action],check=True)


@contextmanager
def development(bootstrap=False):
    privileged('--prepare-lock')
    with LOCK.open('rb') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('Идёт переход сети или восстановление') from error
        privileged('--check-bootstrap' if bootstrap else '--check')
        yield


if __name__=='__main__':
    try:
        if sys.argv[1:]==['--prepare-lock'] and os.geteuid()==0:
            prepare_lock()
            prepare_lock(LOCK.with_name('netvm-setup.lock'))
        elif sys.argv[1:]==['--check-markers'] and os.geteuid()==0:
            check_markers()
        elif sys.argv[1:] in (['--check'],['--check-bootstrap']) and os.geteuid()==0:
            check(sys.argv[1]=='--check-bootstrap')
        elif sys.argv[1:]==['--install-tools'] and os.geteuid()!=0:
            from service_state import setup_lock
            with development(bootstrap=True), setup_lock():
                subprocess.run([str(Path(__file__).with_name('deploy_tools.sh')),'--install-tools'],check=True)
        else:
            sys.exit(2)
    except subprocess.CalledProcessError as error:
        print(f'[FAIL] {error}',file=sys.stderr)
        sys.exit(error.returncode if error.returncode>0 else 128-error.returncode)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
