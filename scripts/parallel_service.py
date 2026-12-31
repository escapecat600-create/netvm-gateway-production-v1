"""Dispatch service preparation and installation only after verifying the guest OS."""
from typing import NamedTuple, Callable

import gateway_service
import socks_blocklist
import ssh_access as access
from pci_audit import require


class Service(NamedTuple):
    prepare: Callable
    apply: Callable


def _openbsd_source(root):
    return gateway_service.prepare_source(root,gateway_service.resolve(root,'socks',os_id='openbsd'))


def _openbsd_configure(config, guest_ssh, p, profile, peers, source):
    gateway_service.verify_dns(gateway_service.resolve(p.ROOT,'socks',os_id='openbsd'),'9.9.9.9',
                               lambda command:access.output(*guest_ssh,command))
    access.playbook(config,None,peers['primary_uuid'],peers['net_uuid'],p.pair(profile),
                    parallel_id=profile['uuid'])


def _netbsd_source(root):
    import netbsd_service
    return netbsd_service.prepare_source(root)


def _netbsd_configure(config, guest_ssh, p, profile, peers, source):
    import netbsd_service
    require(p.load()==profile and access.identity(p.NAME)==profile['uuid']
            and access.identity('sys-firewall')==peers['primary_uuid']
            and access.identity('sys-net')==peers['net_uuid'],'Сменились параметры ВМ до настройки службы')
    netbsd_service.configure(config,profile,source,node=p.node)


SERVICES = {
    ('openbsd','socks'):Service(_openbsd_source,_openbsd_configure),
    ('netbsd','socks'):Service(_netbsd_source,_netbsd_configure),
}


def resolve(node):
    service = SERVICES.get((node.system,node.service))
    require(service is not None,f'Нет реализации {node.service} для {node.system}')
    return service


def prepare(p):
    service = resolve(p.node)
    if p.node.service=='socks':
        socks_blocklist.load(p.ROOT)
    return service.prepare(p.ROOT)
