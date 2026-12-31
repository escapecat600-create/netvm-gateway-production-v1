"""One offline Wi-Fi policy for the Alpine image, updater and PCI preflight."""
import hashlib
from pathlib import Path
import stat

from pci_audit import require

ROOT = Path(__file__).resolve().parent
MODES = ('random', 'permanent')
WAITER = '/usr/local/bin/netvm-wlan'
WAITER_DIRS = ('/usr', '/usr/local', '/usr/local/bin')


def check_waiter(rows, allowed):
    """Validate lstatns of every ancestor and executable followed by its SHA-256."""
    count = len(WAITER_DIRS) + 1
    fields = {}
    for key in ('st_mode', 'st_nlink', 'st_uid', 'st_gid'):
        values = [int(s.split(': ', 1)[1]) for s in rows if s.startswith(key + ': ')]
        require(len(values) == count, 'Неполные атрибуты netvm-wlan')
        fields[key] = values
    modes = fields['st_mode']
    require(not any(fields['st_uid'] + fields['st_gid'])
            and all(stat.S_ISDIR(mode) and not mode & 0o022 for mode in modes[:-1])
            and modes[-1] == stat.S_IFREG | 0o755 and fields['st_nlink'][-1] == 1
            and rows[-1] in allowed, 'Неизвестная версия, ссылки или небезопасные права netvm-wlan')


def render(source: bytes, mode: str) -> bytes:
    # Bind the selected mode to the existing registered helper checksum. No
    # setting passed over SSH can turn off randomization during operation.
    default = b"\nMAC_MODE = 'random'\n"
    if mode not in MODES or source.count(default) != 1:
        raise ValueError('Неизвестный режим MAC или версия помощника Wi-Fi')
    return source.replace(default, b"\nMAC_MODE = '" + mode.encode('ascii') + b"'\n")


def mode_for(checksum: str):
    source = (ROOT / 'netvm_wifi.py').read_bytes()
    for mode in MODES:
        if hashlib.sha256(render(source, mode)).hexdigest() == checksum:
            return mode
    return None


def waiter() -> bytes:
    source = (ROOT / 'alpine_wlan_setup.sh').read_bytes()
    header = f"cat > {WAITER} <<'WAITER'\n".encode()
    if source.count(header) != 1 or source.count(b'\nWAITER\n') != 1:
        raise ValueError('Некорректный шаблон запуска Wi-Fi Alpine')
    body, end, _ = source.split(header)[1].partition(b'\nWAITER\n')
    if not end or not body.startswith(b'#!/bin/sh\nset -eu\n') or b'/usr/local/sbin/netvm-wifi --prepare-radio' not in body:
        raise ValueError('В шаблоне Alpine отсутствует подготовка MAC')
    return body + b'\n'
