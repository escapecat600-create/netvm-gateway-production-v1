"""Trusted storage defaults for the Fedora host. Never override from sudo environment."""
from pathlib import Path

IMAGES = Path('/var/lib/libvirt/images')
SYSTEM_STATE = Path('/var/lib/netvm-gateway')
FREEBSD_BASE = IMAGES/'freebsd-base.qcow2'
OPENBSD_BASE = IMAGES/'openbsd-base.qcow2'
FREEBSD_DISK = IMAGES/'sys-firewall.qcow2'
FREEBSD_SEED = IMAGES/'sys-firewall-seed.iso'
ALPINE_DISK = IMAGES/'sys-net.qcow2'


def require_no_exchange():
    """Check under the setup lock. A dangling symlink also blocks startup."""
    marker = IMAGES/'.netvm-exchange.pending'
    try:
        marker.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise ValueError(f'Не удалось проверить {marker}. Запуск запрещён.') from error
    raise ValueError(f'Незавершённая замена дисков. Запуск запрещён. Проверьте {marker}.')


if __name__=='__main__':
    print(FREEBSD_BASE)
