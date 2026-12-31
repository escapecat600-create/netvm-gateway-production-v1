"""Local undo for services started by setup. No changes to unit enablement."""
from contextlib import contextmanager
import fcntl
from pathlib import Path
import json
import os
import stat
import subprocess
import sys
import time

DRIVERS = ('virtqemud','virtnetworkd','virtstoraged','virtnodedevd','virtsecretd','virtnwfilterd')
UNITS = (['firewalld.service'] + [n+'.socket' for n in (*DRIVERS,'virtlogd','virtlockd')]
         + [n+'-ro.socket' for n in DRIVERS])
BOOT = Path('/proc/sys/kernel/random/boot_id')
BUILD = Path(__file__).resolve().parents[1]/'build'
HOST_LOCK = Path('/run/netvm-setup.lock')


@contextmanager
def setup_lock():
    """Keep setup, service rollback and guest cold operations mutually exclusive."""
    BUILD.mkdir(mode=0o700, exist_ok=True)
    if BUILD.resolve(strict=True)!=BUILD or BUILD.stat().st_uid!=os.getuid():
        raise ValueError('Проверьте владельца и путь каталога build')
    # Keep the checkout lock for older copies. A separate boot-scoped
    # writer lock leaves nested read-only Development checks possible.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(HOST_LOCK,flags)
    except FileNotFoundError as error:
        raise ValueError('Не подготовлена общая блокировка. В режиме Development выполните '
                         'sudo python3 -I scripts/development.py --prepare-lock из корня проекта.') from error
    with os.fdopen(fd, 'rb') as host, \
            os.fdopen(os.open(BUILD/'setup.lock', flags | os.O_CREAT, 0o600), 'rb') as lock:
        for stream in (host,lock):
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size:
                raise ValueError('Некорректная блокировка установки')
        try:
            fcntl.flock(host,fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('Уже выполняется установка, возврат служб или обслуживание FreeBSD') from error
        yield


def inspect(units):
    result = {}
    for unit in units:
        if unit not in UNITS:
            raise ValueError('Неизвестная служба')
        out = subprocess.check_output(['systemctl','show',unit,'-p','ActiveState','-p','UnitFileState',
                                       '-p','ActiveEnterTimestampMonotonic','-p','LoadState'],text=True,timeout=10)
        state = dict(line.split('=',1) for line in out.splitlines() if '=' in line)
        if state['LoadState']!='loaded' or state['ActiveState'] not in ('active','inactive','failed') or not state.get('ActiveEnterTimestampMonotonic') or not state.get('UnitFileState'):
            raise ValueError(f'Неустойчивое состояние {unit}: {state}')
        result[unit] = state
    return result


def save(path, data):
    from state_file import write_json
    write_json(path,data,indent=2)


def start(directory, before, needed):
    path = directory/'services.json'
    if inspect(list(before))!=before:
        raise ValueError('Состояние служб изменилось при подтверждении')
    journal = dict(boot=BOOT.read_text(),before=before,requested=needed)
    save(path,journal)
    print(f'[HOST] Локальный возврат служб до создания ВМ: ./install.sh --restore-services {directory.name}',flush=True)
    try:
        subprocess.run(['sudo','systemctl','start',*needed],check=True,timeout=100)
    finally:
        for attempt in range(3):
            try:
                journal['after'] = inspect(needed)
                break
            except (ValueError,OSError,subprocess.SubprocessError) as error:
                if attempt==2:
                    raise RuntimeError(f'Неполный журнал {path}. Не подтверждены службы {", ".join(needed)}. '
                                       'Автоматическая остановка запрещена.') from error
                print(f'[WARN] {error}. Повтор опроса служб.',file=sys.stderr)
                time.sleep(1)
        save(path,journal)
    if any(v['ActiveState']!='active' for v in journal['after'].values()):
        raise RuntimeError('Не все службы запустились')


def targets(journal):
    if journal['boot']!=BOOT.read_text():
        raise ValueError('Снимок относится к другой загрузке')
    units = journal['requested']
    current = inspect(units)
    failed = [unit for unit in units if current[unit]['ActiveState']=='failed']
    if failed:
        raise ValueError(f'Сбой служб {", ".join(failed)}. Проверьте systemctl --failed.')
    after = journal.get('after')
    unknown = [unit for unit in units if current[unit]['ActiveState']!='inactive'
               and (not isinstance(after,dict) or not isinstance(after.get(unit),dict))]
    if unknown:
        raise ValueError(f'Неполный журнал. Нельзя подтвердить запуск {", ".join(unknown)}. '
                         'Остановка запрещена. Проверьте systemctl status для этих служб.')
    result = []
    for unit in reversed(units):
        old, new = journal['before'][unit], current[unit]
        if old['ActiveState']!='inactive' or new['UnitFileState']!=old['UnitFileState']:
            raise ValueError(f'Изменены настройки {unit}')
        if new['ActiveState']=='active':
            if new!=journal['after'][unit]:
                raise ValueError(f'{unit} перезапущена после установки')
            result.append(unit)
    return result


def restore(name):
    if (not sys.stdin.isatty() or os.geteuid()==0 or os.getenv('SSH_CONNECTION')
            or Path(name).name!=name or not name.startswith('before-services-')):
        raise ValueError('Нужны локальный терминал и имя снимка из журнала')
    with setup_lock():
        _restore(name)


def _restore(name):
    path = BUILD/name/'services.json'
    if path.resolve(strict=True)!=path or path.stat().st_uid!=os.getuid():
        raise ValueError('Некорректный снимок служб')
    data = json.loads(path.read_text())
    def check():
        for marker in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled',
                       '/run/netvm-transition/pending','/run/netvm-transition/restore'):
            subprocess.run(['sudo','test','!','-e',marker],check=True)
        if (BUILD.parent/'infra/terraform.tfstate').exists():
            raise ValueError('Есть state. Требуется отдельная сверка работающей установки.')
        subprocess.run(['sudo','python3','-I',str(Path(__file__).with_name('check_autostart.py'))],check=True)
        # Do not activate a socket solely to determine whether a rollback is possible.
        running = subprocess.check_output(['sudo','python3','-I','-c',
            'import os; p="/run/libvirt/qemu"; print(any(x.endswith(".pid") for x in os.listdir(p)) if os.path.isdir(p) else False)'],
            text=True,timeout=20).strip() != 'False'
        if running:
            raise ValueError('Найдены PID гостевых ВМ. Остановка служб запрещена.')
        return targets(data)
    units = check()
    if not units:
        print('Службы уже остановлены.')
        return
    print('Будут остановлены',*units)
    if 'firewalld.service' in units:
        print('[WARN] Остановка firewalld может открыть сетевой доступ к хосту.')
    if input('Для возврата введите RESTORE: ')!='RESTORE' or units!=check():
        raise ValueError('Отмена либо состояние изменилось')
    subprocess.run(['sudo','systemctl','stop',*units],timeout=100,check=True)
    if targets(data):
        raise RuntimeError('Некоторые службы остались активны')
    print('[OK] Запрошенные службы остановлены. Пакеты и сети libvirt сохранены.')


if __name__=='__main__':
    try:
        restore(sys.argv[1])
    except (ValueError,RuntimeError,KeyError,OSError,EOFError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
