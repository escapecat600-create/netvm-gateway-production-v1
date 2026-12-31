"""Local hardware profiles for the fixed Production v1 topology."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pci_audit as pci
from pci_audit import require

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / '.hardware-profiles'
FIELDS = ('USB_PCI_BDF', 'USB_PCI_ID', 'USB_IOMMU_GROUP', 'USB_PCI_PATH')


def machine():
    value = Path('/etc/machine-id').read_text().strip()
    require(re.fullmatch('[a-f0-9]{32}', value) and int(value, 16), 'Invalid machine-id')
    return hashlib.sha256(('netvm-gateway/v1/' + value).encode()).hexdigest()


def validate_name(name):
    require(isinstance(name, str) and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}', name),
            'Имя профиля должно содержать 1–48 символов A-Z, a-z, 0-9, _ или - и начинаться с буквы или цифры.')


def validate_profile(entry):
    require(isinstance(entry, dict) and set(entry) == set(FIELDS), 'Invalid PCI fields')
    patterns = (pci.BDF, '[a-f0-9]{4}:[a-f0-9]{4}', '[0-9]+',
                r'pci[0-9a-f]{4}:[0-9a-f]{2}(/[01][0-9a-f]\.[0-7])+/[0-9a-f]{4}:[0-9a-f]{4}')
    for key, pattern in zip(FIELDS, patterns):
        require(isinstance(entry[key], str) and re.fullmatch(pattern, entry[key]), f'Invalid {key}')


def read_state(path, host):
    state = json.loads(path.read_text())
    require(isinstance(state, dict) and set(state) == {'version', 'machine', 'profiles', 'active'}
            and state['version'] == 1 and isinstance(state['profiles'], dict), 'Invalid profile file')
    require(state['machine'] == host, 'Копия принадлежит другой установке Fedora.')
    for name, entry in state['profiles'].items():
        validate_name(name)
        validate_profile(entry)
    active = state['active']
    require(active is None or (isinstance(active, str) and active in state['profiles']),
            'Invalid active profile')
    return state


def write_state(path, state, replace=False):
    from state_file import write_json
    write_json(path,state,replace=replace,indent=2,sort_keys=True)


def confirm(entry):
    pci.check(entry)
    pci.confirm_controller(entry['USB_PCI_BDF'],
                           'Использовать в профиле этот контроллер? Убедитесь, что все его порты можно выделить Alpine.')
    pci.check(entry)


def current_entry():
    host = machine()
    state = read_state(STORE / (host + '.json'), host)
    require(state['active'], 'Нет активного аппаратного профиля sys-net')
    return state['profiles'][state['active']]


def execute(action, name=None, bdf=None, file=None):
    host = machine()
    path = STORE / (host + '.json')
    writing = action in ('create', 'select', 'restore', 'import-legacy', 'enroll')
    if writing:
        from development import development
        STORE.mkdir(mode=0o700, exist_ok=True)
        require(not STORE.is_symlink() and STORE.stat().st_uid == os.geteuid()
                and STORE.stat().st_mode & 0o077 == 0, 'Проверьте владельца и права каталога профилей (0700).')
        with development(), (STORE/'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return process(path, host, action, name, bdf, file)
    return process(path, host, action, name, bdf, file)


def process(path, host, action, name, bdf, file):
    state = read_state(path, host) if path.exists() else dict(version=1, machine=host, profiles={}, active=None)
    profiles = state['profiles']
    active = state['active']
    if action == 'current':
        if active:
            print(' '.join(profiles[active][key] for key in FIELDS))
        return
    if action == 'list':
        if not profiles:
            print('Для этой машины нет профилей.')
        for key, entry in sorted(profiles.items()):
            print('*' if key == active else ' ', key, *(entry[k] for k in FIELDS))
        return
    if action == 'backup':
        require(profiles, 'Нет профилей для копирования.')
        write_state(file, state)
        return
    if action == 'restore':
        saved = read_state(file, host)['profiles']
        for key, entry in saved.items():
            require(key not in profiles or profiles[key] == entry, f'Конфликт профиля {key}. Изменения отменены.')
        profiles.update(saved)
    elif action in ('create', 'enroll', 'import-legacy'):
        validate_name(name)
        if action == 'import-legacy':
            lines = (ROOT / 'hardware.local.env').read_text().splitlines()
            require(len(lines) == len(FIELDS), 'Invalid hardware.local.env')
            entry = dict(line.split('=', 1) for line in lines)
        else:
            require(re.fullmatch(pci.BDF, bdf), 'Invalid BDF')
            entry = pci.inspect(pci.PCI / bdf)
        validate_profile(entry)
        require(name not in profiles or (action == 'enroll' and profiles[name] == entry),
                'Профиль уже существует. Выберите новое имя.')
        confirm(entry)
        profiles[name] = entry
        if action == 'enroll':
            state['active'] = name
    elif action in ('select', 'verify'):
        name = name or active
        require(name in profiles, 'Профиль не найден или не выбран.')
        if action == 'verify':
            pci.check(profiles[name])
            return
        confirm(profiles[name])
        state['active'] = name
    else:
        raise ValueError('Unknown action')
    write_state(path, state, replace=True)
    print('Выбранный профиль:', state['active'] or 'нет', '— XML, PCI и сеть не изменялись.')


def main():
    parser = argparse.ArgumentParser(prog='netvm profile')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('list')
    sub.add_parser('current')
    for action in ('create', 'select', 'import-legacy'):
        cmd = sub.add_parser(action)
        cmd.add_argument('name')
        if action == 'create':
            cmd.add_argument('bdf')
    sub.add_parser('verify').add_argument('name', nargs='?')
    for action in ('backup', 'restore'):
        sub.add_parser(action).add_argument('file', type=Path)
    execute(**vars(parser.parse_args()))


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
