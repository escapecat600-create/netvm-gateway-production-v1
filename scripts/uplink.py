"""Read-only checks for active links outside the v1 recovery procedure."""
from pathlib import Path
import sys


def check_links(root=Path('/sys/class/net')):
    unsupported = []
    for link in root.iterdir():
        flags = int((link / 'flags').read_text(), 0)
        if not flags & 0x1:  # IFF_UP
            continue
        if flags & 0x10 or (link / 'tun_flags').exists():  # IFF_POINTOPOINT or TUN/TAP
            # libvirt TAPs connect guests to bridges, not host uplinks.
            if not flags & 0x10 and (link / 'master').is_symlink() and any(
                    (link/'master').resolve(strict=True) == (root/bridge).resolve()
                    for bridge in ('virbr-netvm', 'virbr-netwan')):
                continue
            unsupported.append(link.name)
    if unsupported:
        raise ValueError('Активные интерфейсы вне процедуры восстановления: ' +
                         ', '.join(sorted(unsupported)) + '. Переключение запрещено.')


if __name__ == '__main__':
    try:
        check_links()
    except (ValueError, OSError) as exc:
        sys.exit(f'[FAIL] {exc}')
    print('Активных point-to-point интерфейсов и отдельных TUN/TAP не обнаружено.')
