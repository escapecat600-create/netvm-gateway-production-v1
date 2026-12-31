"""OS-specific base image and SSH checks, independent of the selected service."""
from typing import NamedTuple, Callable
import firewall_os
import openbsd_image
import prepare_openbsd
import verify_freebsd
from pci_audit import require
from verified_download import fetch


class Platform(NamedTuple):
    name: str
    build: Callable
    login_checks: Callable
    dns_diagnostic: str | None = None
    trace_boot: bool = False


def _openbsd(root, output, ip, admin, *, node):
    iso = fetch(root,prepare_openbsd.ISO_URL,openbsd_image.ISO_SHA256)
    return openbsd_image.build(iso,output,ip,admin,parallel=True,node=node)


def _netbsd(root, output, ip, admin, *, node):
    import netbsd_image
    return netbsd_image.build(root,output,ip,admin,node=node)


def _netbsd_checks(ip, *, node):
    import netbsd_platform
    return netbsd_platform.login_checks(ip,node=node)


PLATFORMS = {
    'openbsd': Platform('OpenBSD',_openbsd,
        lambda ip,*,node:verify_freebsd.login_checks(ip,firewall_os.SYSTEMS['openbsd'],parallel=True,node=node),
        trace_boot=True,
        dns_diagnostic="dig +time=2 +tries=1 +short @9.9.9.9 api.ipify.org A"
                       " | grep -E '^[0-9]+([.][0-9]+){3}$' || true"),
    'netbsd': Platform('NetBSD',_netbsd,_netbsd_checks),
}


def resolve(node):
    require(node.system in PLATFORMS,'Нет сборщика для выбранной ОС')
    return PLATFORMS[node.system]


def recovery(gateway):
    """A disk driver may only touch its own explicitly bound registration."""
    import recover_openbsd
    return recover_openbsd if gateway is recover_openbsd.node else None
