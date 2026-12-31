"""Private, per-checkout SOCKS credentials. Never write secrets to the project."""
import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import re
import stat
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MARKER = Path('infra/.netvm-socks-enabled')


def validate(user, password):
    if not isinstance(user, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', user):
        raise ValueError('Логин SOCKS должен содержать 1–64 символа A-Z, a-z, 0-9, точку, дефис или подчёркивание')
    if (not isinstance(password, str) or not re.fullmatch(r'[ -~]{1,255}', password)
            or '{' in password or '}' in password):
        raise ValueError('Пароль SOCKS должен содержать 1–255 печатных ASCII-символов без фигурных скобок')
    return {'user': user, 'password': password}


def owner():
    return int(os.environ.get('SUDO_UID', '0')) if os.geteuid() == 0 else os.geteuid()


def read_private(path, limit=2048):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError('Нужен обычный личный файл пароля с правами 0600')
        data = stream.read(limit+1)
        if len(data) > limit:
            raise ValueError('Файл пароля слишком большой')
        return data.decode('utf-8')


def location():
    home = Path(pwd.getpwuid(owner()).pw_dir) if os.geteuid() == 0 else Path.home()
    key = hashlib.sha256(os.fsencode(ROOT)).hexdigest()
    return home/'.config'/'netvm-gateway'/(key+'.json')


def check_directory(path):
    info = path.stat()
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != owner() or info.st_mode & 0o077):
        raise ValueError('Каталог учётных данных SOCKS должен принадлежать пользователю и иметь права 0700')


def load(ep):
    path = location()
    if not os.path.lexists(path):
        if os.path.lexists(ROOT/MARKER):
            raise ValueError('Нет сохранённых учётных данных SOCKS. Восстановите файл или задайте пару при настройке.')
        return None
    check_directory(path.parent)
    try:
        data = json.loads(read_private(path))
        if set(data) == {'uri','user','password'} and data['uri'] == ep.uri:
            return validate(data['user'], data['password'])
    except (ValueError, KeyError, TypeError):
        pass
    raise ValueError('Повреждены учётные данные SOCKS или изменился адрес профиля')


@contextmanager
def staged(ep, credentials):
    """Preflight storage before changing FreeBSD. Publish only after success."""
    if credentials is None:
        yield
        return
    data = validate(**credentials)
    path = location()
    if os.geteuid() != owner():
        raise ValueError('Сохранение пароля выполняется обычным пользователем')
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    check_directory(path.parent)
    if os.path.lexists(path) and (path.is_symlink() or not path.is_file()):
        raise ValueError('Неверный тип файла учётных данных SOCKS')
    content = json.dumps(dict(uri=ep.uri, **data))
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
            # Missing credentials must stop future checks, even after moving the checkout.
            marker = ROOT/MARKER
            if not os.path.lexists(marker):
                marker.touch(mode=0o600, exist_ok=False)
            if marker.is_symlink() or not marker.is_file() or marker.stat().st_size:
                raise ValueError('Неверная отметка авторизации SOCKS')
            yield
            if read_private(tmp.name) != content:
                raise ValueError('Изменились временные учётные данные SOCKS')
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def save(ep, credentials):
    with staged(ep, credentials):
        pass
