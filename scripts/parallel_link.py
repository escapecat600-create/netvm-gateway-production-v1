"""Host compatibility with the deployed uplink protocols. No runtime policy from a plan."""
from dataclasses import dataclass
import hashlib
from pathlib import Path
from types import ModuleType

from gateway_nodes import ALIASES
import parallel_alpine as single
import parallel_alpine_v2 as multi
from pci_audit import require


@dataclass(frozen=True)
class Port:
    field: str
    client: ModuleType
    busy: str


# Preserve the pinned helper bytes and the on-disk registration format. The
# transport is a property of the provisioned link, independent of the guest OS.
PORTS = {
    ALIASES['gateway-1']: Port('mac',single,single.ERRORS['busy']),
    ALIASES['gateway-2']: Port('netbsd_mac',multi,
        ALIASES['gateway-2']+'. Alpine уже меняет правила дополнительного шлюза'),
}


def port(node):
    spec = PORTS.get(node.name)
    require(spec and ALIASES.get(node.role)==node.name and multi.NETWORKS.get(node.name)==node.segment,
            f'Нет подтверждённой привязки порта {node.role}')
    return spec


def registered(node, record, uid, mac, digest, recovery):
    spec = port(node)
    if 'netbsd_mac' in record:
        if not recovery:
            digest = hashlib.sha256(multi.source()).hexdigest()
        valid = set(record)=={'uuid','mac','netbsd_mac','sha256'} and record[spec.field]==mac
    else:
        if not recovery:
            digest = hashlib.sha256(Path(single.__file__).read_bytes()).hexdigest()
        valid = spec.client is single and record==dict(uuid=uid,mac=mac,sha256=digest)
    return valid and record['uuid']==uid and record['sha256']==digest
