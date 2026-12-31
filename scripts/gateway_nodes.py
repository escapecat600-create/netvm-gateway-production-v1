"""Deployment identities and links. OS and service do not determine the node ID."""
from dataclasses import dataclass
from ipaddress import IPv4Network
from pathlib import Path
import re
import sys

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

from pci_audit import require

UPLINK = 'sys-net'
PRIMARY = 'sys-firewall'


@dataclass(frozen=True)
class Stage:
    name: str
    system: str
    service: str
    upstream: str


@dataclass(frozen=True)
class Node(Stage):
    link: str
    bridge: str
    segment: str
    directory: str
    role: str

    @property
    def network(self):
        return IPv4Network(self.segment)

    @property
    def address(self):
        return str(self.network[2])

    @property
    def gateway(self):
        return str(self.network[1])


def sequence(nodes, roots):
    """Order shared dependencies once, without recursion or a depth limit."""
    nodes = tuple(nodes)
    roots = set(roots)
    for n in nodes:
        require(all(isinstance(v,str) and re.fullmatch(r'[a-z][a-z0-9-]*',v)
                    for v in (n.name,n.system,n.service,n.upstream)), 'Некорректное имя узла, ОС, службы или шлюза')
    by_name = {n.name:n for n in nodes}
    require(len(nodes)==len(by_name) and not roots.intersection(by_name),'Повтор имени узла')
    done, result = roots, []
    for node in nodes:
        path, seen = [], set()
        name = node.name
        while name not in done:
            require(name in by_name,f'Не найден вышестоящий узел {name}')
            require(name not in seen,f'Цикл маршрута через {name}')
            seen.add(name)
            path.append(by_name[name])
            name = by_name[name].upstream
        done.update(seen)
        result.extend(reversed(path))
    return tuple(result)


def order(nodes, roots):
    """Additionally check the resources of a concrete deployment."""
    nodes = sequence(nodes,roots)
    for attr in ('link','bridge','directory'):
        require(len({getattr(n,attr) for n in nodes})==len(nodes),'Повтор сети, моста или профиля')
    subnets = [IPv4Network('10.137.0.0/24'),IPv4Network('10.137.1.0/24')]
    for n in nodes:
        require(all(re.fullmatch(r'[a-z][a-z0-9-]*',v) for v in (n.link,n.bridge))
                and len(n.bridge)<=15 and n.link not in ('netvm-isolated','netvm-wan')
                and n.bridge not in ('virbr-netvm','virbr-netwan')
                and Path(n.directory).name==n.directory and n.directory.startswith('.netvm-')
                and n.network.prefixlen==30 and n.network.is_private and
                not any(n.network.overlaps(other) for other in subnets),
                f'Некорректный узел или пересечение подсетей {n.name}')
        subnets.append(n.network)
    return nodes


# Only the two explicitly provisioned links to sys-net are enabled in Development.
# Adding a node to a plan alone does not grant it an interface or forwarding.
ADDITIONAL = order((
    Node('sys-openbsd','openbsd','socks',UPLINK,'netvm-openbsd-wan','virbr-netobs',
         '10.137.2.0/30','.netvm-parallel','gateway-1'),
    Node('sys-netbsd','netbsd','socks',UPLINK,'netvm-netbsd-wan','virbr-netnbs',
         '10.137.3.0/30','.netvm-netbsd','gateway-2'),
),{UPLINK})


def aliases(nodes):
    """Keep deployment identities stable when the display order changes."""
    nodes = tuple(nodes)
    roles = {n.role:n.name for n in nodes}
    require(len(roles)==len(nodes) and all(re.fullmatch('gateway-[1-9][0-9]*',r) for r in roles)
            and not set(roles).intersection(n.name for n in nodes), 'Конфликт обозначений шлюзов')
    return roles


ALIASES = aliases(ADDITIONAL)
ROLES = {UPLINK:'uplink',PRIMARY:'primary',**{name:role for role,name in ALIASES.items()}}


def deployment(start=None, *, details=False):
    """Public roles are independent of libvirt IDs, disk paths and OS drivers."""
    nodes = (Stage(PRIMARY,'freebsd','socks',UPLINK),*ADDITIONAL)
    if start:
        nodes = tuple(reversed(path_to_root(nodes,PRIMARY if start=='primary' else ALIASES.get(start,start))))
    print('[PLAN] Логическая схема. Доступность служб и оборудования не проверяется.')
    for node in nodes:
        info = f' ({node.name}, {node.system})' if details else ''
        print(f'{ROLES[node.name]}{info} [{node.service}] → {ROLES[node.upstream]}')


def read_plan(source):
    """Topology only. No shell, paths, credentials or runtime resources in a plan."""
    import json
    def fields(pairs):
        require(len(dict(pairs))==len(pairs),'Повтор поля в описании узла')
        return dict(pairs)
    rows = json.loads(source,object_pairs_hook=fields)
    require(isinstance(rows,list) and rows,'Ожидался непустой список узлов JSON')
    for row in rows:
        require(isinstance(row,dict) and set(row)=={'name','system','service','upstream'},
                'Укажите у каждого узла name, system, service и upstream')
    return sequence((Stage(**row) for row in rows),{'sys-net'})


def path_to_root(nodes, start):
    """Follow a client path in a validated plan, excluding unrelated branches."""
    by_name = {n.name:n for n in nodes}
    require(start in by_name,'Не найден начальный узел в плане')
    path = []
    while start!='sys-net':
        path.append(by_name[start])
        start = path[-1].upstream
    return tuple(path)


def preview(nodes,start=None):
    if start:
        nodes = tuple(reversed(path_to_root(nodes,start)))
    print('[PLAN] Логическая схема. Доступность служб и оборудования не проверяется.')
    for node in nodes:
        print(f'{node.name} ({node.system}, {node.service}) → {node.upstream}')
    if start:
        print('Путь трафика', ' → '.join([*(n.name for n in reversed(nodes)),'sys-net']))
    else:
        print('По зависимостям от выхода к клиентам', ', '.join(['sys-net',*(n.name for n in nodes)]))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(prog='./netvm parallel plan',allow_abbrev=False,
                                     description='Проверить структуру маршрутов без запуска ВМ')
    parser.add_argument('--file',type=Path,help='JSON с логической схемой вместо стандартных маршрутов')
    parser.add_argument('--node',help='Показать путь только для этого узла')
    parser.add_argument('--details',action='store_true',help='Показать также имена доменов и драйверы')
    options = parser.parse_args()
    try:
        if options.file:
            preview(read_plan(options.file.read_text(encoding='utf-8')),options.node)
        else:
            deployment(options.node,details=options.details)
    except (OSError,ValueError,RecursionError) as error:
        sys.exit(f'[FAIL] {error}')
