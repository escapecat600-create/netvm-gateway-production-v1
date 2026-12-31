"""Check the local system QEMU autostart directory before contacting libvirt."""
import os
from pathlib import Path
import sys


def check_autostart(directory=Path('/etc/libvirt/qemu/autostart'), *, allow_existing_freebsd=False):
    try:
        entries = os.listdir(directory)
    except FileNotFoundError:
        if directory.is_symlink():
            raise ValueError(f'Broken autostart directory: {directory}')
        return
    # QEMU keeps separate links for persistent and next-boot-only autostart.
    for domain in ('sys-net','sys-firewall'):
        if domain+'.xml.once' in entries:
            raise ValueError(f'Включён одноразовый автозапуск {domain}. Проверьте конфигурацию libvirt до запуска.')
    if 'sys-net.xml' in entries:
        raise ValueError('Автозапуск sys-net обходит проверку PCI. Сохраните XML и проверьте libvirt.')
    if not allow_existing_freebsd and 'sys-firewall.xml' in entries:
        raise ValueError('Включён автозапуск sys-firewall. Выполните ./install.sh --disable-freebsd-autostart')


if __name__ == '__main__':
    try:
        if sys.argv[1:] not in ([], ['--allow-existing-freebsd']):
            sys.exit(2)
        check_autostart(allow_existing_freebsd=bool(sys.argv[1:]))
    except (ValueError, OSError) as exc:
        sys.exit(f'[FAIL] {exc}')
