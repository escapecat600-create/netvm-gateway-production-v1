"""OS selection and installation identity for sys-firewall. No service configuration."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import NamedTuple

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import locations
from state_file import write_json

ROOT = Path(__file__).resolve().parents[1]
SELECTION = Path('infra/netvm-firewall.auto.tfvars.json')
RECEIPT = Path('infra/netvm-openbsd.json')
PENDING = Path('infra/.netvm-state-openbsd-pending.json')


class System(NamedTuple):
    name: str
    base: Path
    lan: str
    wan: str
    seed: bool


SYSTEMS = {
    'freebsd': System('FreeBSD', locations.FREEBSD_BASE, 'vtnet0', 'vtnet1', True),
    'openbsd': System('OpenBSD', locations.OPENBSD_BASE, 'vio0', 'vio1', False),
}


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('Повторяющиеся поля профиля sys-firewall')
    return result


def _read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        uid = int(os.environ.get('SUDO_UID', '0')) if os.geteuid() == 0 else os.geteuid()
        if (st.st_uid != uid or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077
                or path.resolve(strict=True) != path or st.st_size > 4096):
            raise ValueError(f'Проверьте владельца, тип и режим 0600 файла {path}')
        data = f.read(4097)
    obj = json.loads(data, object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise ValueError(f'Неверный формат {path}')
    return obj, hashlib.sha256(data).hexdigest()


def current(root=None):
    root = root or ROOT
    path = root / SELECTION
    # FreeBSD was the only system before the introduction of explicit selection.
    choice = 'freebsd'
    if os.path.lexists(path):
        record, _ = _read(path)
        choice = record.get('firewall_os')
        if not isinstance(choice, str) or choice not in SYSTEMS or set(record) != {'firewall_os'}:
            raise ValueError('Неизвестная ОС sys-firewall. Проверьте копию профиля.')
    if choice != 'openbsd' and any(os.path.lexists(root / p) for p in (RECEIPT, PENDING)):
        raise ValueError('Найдена запись OpenBSD без согласованного выбора ОС. Восстановите профиль.')
    return choice


def system(root=None):
    return SYSTEMS[current(root)]


def check_manifest(root, manifest):
    """Validate the OS-dependent part of the selected topology."""
    choice = current(root)
    spec = SYSTEMS[choice]
    profile = manifest['firewall_guest']
    definition = profile['operating_systems'][choice]
    if (profile['selection_file'] != str(SELECTION) or profile['default'] != 'freebsd'
            or profile['selection'] != 'once_per_deployment'
            or definition['interfaces'] != [spec.lan,spec.wan]
            or definition['image'] != str(spec.base)
            or definition['bootstrap'] != ('nocloud' if spec.seed else 'offline_autoinstall')
            or (not spec.seed and (definition['receipt'] != str(RECEIPT)
                                   or definition['pending_publication'] != str(PENDING)))):
        raise ValueError('Профиль ОС sys-firewall расходится с манифестом')


def choose(requested=None, root=None, *, save=False):
    """Run once before privileged steps and again under the setup lock."""
    root = root or ROOT
    selected = current(root)
    if requested is not None and (not isinstance(requested, str) or requested not in SYSTEMS):
        raise ValueError('Допустимые ОС sys-firewall — freebsd, openbsd')
    fixed = any(os.path.lexists(root / f) for f in (
        SELECTION, 'infra/terraform.tfstate', 'infra/terraform.tfstate.backup',
        'infra/.terraform.tfstate.lock.info', 'build/freebsd-power.json'))
    if fixed:
        if requested is not None and requested != selected:
            raise ValueError(f'За установкой закреплена {SYSTEMS[selected].name}. '
                             'Смена ОС у существующей ВМ запрещена. Сохраните state и диски.')
        return selected
    selected = requested or selected
    if save:
        directory = (root/SELECTION).parent
        if directory.resolve(strict=True) != directory:
            raise ValueError('Недопустимый путь каталога infra')
        write_json(root / SELECTION, {'firewall_os': selected}, replace=False)
        if current(root) != selected:
            raise ValueError('Во время подготовки изменилась ОС sys-firewall')
    return selected


def public_key(value):
    fields = value.strip().split()
    if ('\n' in value.strip() or len(fields) < 2 or fields[0] != 'ssh-ed25519'
            or not re.fullmatch(r'AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}', fields[1])):
        raise ValueError('Требуется открытый ключ SSH Ed25519')
    return ' '.join(fields[:2])


def receipt(ep, admin, root=None, *, expected_hash=None):
    """Bind the host key to the offline installation and its OpenTofu output."""
    root = root or ROOT
    if current(root) != 'openbsd':
        raise ValueError('Нужен профиль OpenBSD')
    record, digest = _read(root / RECEIPT)
    if (expected_hash is not None and digest != expected_hash
            or set(record) != {'version','lan_ip','admin','host_key','base_sha256'}
            or record['version'] != '8.0' or record['lan_ip'] != ep.ip
            or record['admin'] != public_key(admin)
            or not isinstance(record['host_key'],str) or public_key(record['host_key']) != record['host_key']
            or record['host_key'] == record['admin']
            or not isinstance(record['base_sha256'],str)
            or not re.fullmatch('[a-f0-9]{64}', record['base_sha256'])):
        raise ValueError('Установка OpenBSD расходится с адресом, ключом, образом или state')
    return record


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--base']:
            print(system().base)
        elif sys.argv[1:] == ['--freebsd-only']:
            if current() != 'freebsd':
                raise ValueError('Эта операция предназначена только для FreeBSD.')
        elif not sys.argv[1:]:
            print(current())
        else:
            raise ValueError('Неизвестный запрос профиля')
    except (OSError, ValueError) as error:
        sys.exit(f'[FAIL] {error}')
