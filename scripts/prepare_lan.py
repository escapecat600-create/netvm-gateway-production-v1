"""Prepare the local libvirt LAN independently of PCI enrollment."""
from ipaddress import ip_network
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

from gateway_nodes import ADDITIONAL
from pci_audit import require
from recovery import routing_context, DEFAULTS, HALVES
from topology import LAN, WAN, network

ROOT = Path(__file__).resolve().parents[1]
XML = ROOT / 'scripts/isolated.xml'
BRIDGE = 'virbr-netvm'
PROJECT_BRIDGES = {BRIDGE, 'virbr-netwan', *(node.bridge for node in ADDITIONAL)}
SUBNETS = (ip_network('10.137.0.0/24'), ip_network('10.137.1.0/24'))


def run(*args):
    return subprocess.check_output(args, text=True, timeout=60).strip()


def virsh(*args):
    return run('sudo', 'virsh', '-c', 'qemu:///system', *args)


def routes():
    table = {fam: json.loads(run('ip', '-j', fam, 'route', 'show', 'table', 'all'))
            for fam in ('-4', '-6')}
    # Freeze kernel lookups now. Re-reading them after a change loses the original path.
    families = {fam for fam, rows in table.items() for row in rows
                if row.get('dst') in DEFAULTS + HALVES}
    table['observed'] = routing_context(families, run)
    return table


SPLIT = ('0.0.0.0/1', '128.0.0.0/1')


def split_default(rows):
    """Recognize only paired unicast routes with the same forwarding path."""
    halves = {dst: set() for dst in SPLIT}
    for r in rows:
        dst = r.get('dst')
        if dst not in halves:
            continue
        dev = r.get('dev')
        require(dev and dev != BRIDGE and r.get('type', 'unicast') == 'unicast'
                and not r.get('nexthops') and not r.get('via'),
                f'Неоднозначный маршрут {dst} через {dev}.')
        halves[dst].add((str(r.get('table', 'main')), dev, r.get('gateway', '')))
    require(halves[SPLIT[0]] == halves[SPLIT[1]],
            'Не совпадают пути 0.0.0.0/1 и 128.0.0.0/1. Требуется проверка маршрутов.')
    return bool(halves[SPLIT[0]])


def check_routes(table, active):
    paired = split_default(table['-4'])
    for route in table['-4']:
        dst = route.get('dst', 'default')
        if dst == 'default' or (paired and dst in SPLIT):
            continue
        net = ip_network(dst, strict=False)
        if net.prefixlen == 0:
            continue
        if active and route.get('dev') == BRIDGE and net.subnet_of(SUBNETS[0]):
            continue
        require(not any(net.overlaps(pool) for pool in SUBNETS),
                f'Конфликт маршрута {dst} через {route.get("dev", "?")} с подсетями проекта.')


def defaults(table):
    return sorted((fam, r['dst'], r.get('dev',''), r.get('gateway',''), str(r.get('table','main')), r.get('metric',0))
                  for fam in ('-4','-6') for r in table[fam]
                  if r.get('dst') in DEFAULTS + HALVES)


def paths(table):
    observations = table['observed']
    for info in observations.values():
        require(all(p['dev'] not in PROJECT_BRIDGES for p in info['paths'].values()),
                'Внешний маршрут ведёт через мост проекта.')
    return observations


def unchanged(before,after):
    return defaults(before)==defaults(after) and paths(before)==paths(after)


def check_xml(xml):
    network(xml, LAN)
    root = ET.fromstring(xml)
    require(root.find("bridge[@zone='drop']") is not None, 'Отсутствует зона drop в XML.')
    require(root.find('route') is None, 'Неожиданные маршруты в XML.')


def inspect():
    run('sudo', 'firewall-cmd', '--state')
    names = virsh('net-list', '--all', '--name').splitlines()
    active = LAN in virsh('net-list', '--name').splitlines()
    require(WAN not in names and 'sys-firewall' not in virsh('list','--all','--name').splitlines(),
            'Обнаружено существующее развёртывание. Проверьте STATE_MIGRATION.md.')
    saved = virsh('net-dumpxml', LAN, '--inactive') if LAN in names else None
    if saved is not None:
        check_xml(saved)
    if active:
        check_xml(virsh('net-dumpxml', LAN))
    else:
        require(not (Path('/sys/class/net') / BRIDGE).exists(), 'Имя моста уже занято.')
    table = routes()
    check_routes(table, active)
    require(defaults(table), 'Нет исходного маршрута по умолчанию. Проверьте Development mode.')
    return saved, active, table


def verify(before, original_paths):
    check_xml(virsh('net-dumpxml', LAN))
    run('sudo', 'firewall-cmd', '--zone=drop', '--query-interface='+BRIDGE)
    link, = json.loads(run('ip', '-j', '-4', 'addr', 'show', 'dev', BRIDGE))
    require('UP' in link['flags'] and [(a['local'],a['prefixlen']) for a in link['addr_info']]
            == [('10.137.0.2',24)], 'Не подтверждены адрес и состояние моста.')
    after = routes()
    check_routes(after, True)
    require(defaults(after) == defaults(before) and paths(after) == original_paths,
            'После запуска изменились маршруты выхода. Проверьте сеть.')


def prepare():
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'), 'Требуется локальная консоль.')
    require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled')),
            'Требуется Development mode.')
    run('sudo','python3','-I',str(ROOT/'scripts/check_autostart.py'))
    check_xml(XML.read_text())
    saved, active, table = inspect()
    original_paths = paths(table)
    if split_default(table['-4']):
        print('[INFO] Обнаружена пара маршрутов /1. Проверю сохранение обоих путей выхода.')
        print('Адреса 10.137.0.0/24 будут локальными. Если они нужны через туннель, отмените операцию.')
    folder = ROOT/'build'
    folder.mkdir(exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix='before-lan-', dir=folder))
    (backup/'routes.json').write_text(json.dumps(table))
    if saved:
        (backup/'network.xml').write_text(saved)
    inventory = ROOT/'ansible/inventory.yml'
    if inventory.exists():
        (backup/'inventory.yml').write_bytes(inventory.read_bytes())
    print('Снимок маршрутов, имеющихся XML LAN и inventory:', backup)
    print('Будет проверена или создана netvm-isolated (virbr-netvm, 10.137.0.2/24) с автозапуском.')
    require(input('Локальное восстановление и резервная копия готовы. Продолжить? [YES] ') == 'YES',
            'Отменено до изменений.')
    current, running, latest = inspect()
    require((saved, active, defaults(table)) == (current, running, defaults(latest)),
            'Состояние изменилось во время подтверждения.')
    require(paths(latest) == original_paths, 'Путь выхода изменился во время подтверждения.')
    if saved is None:
        virsh('net-define', str(XML))
    if not active:
        virsh('net-start', LAN)
    verify(table, original_paths)
    virsh('net-autostart', LAN)
    print('[OK] netvm-isolated активна, адрес и зона drop проверены, маршруты по умолчанию сохранены.')


if __name__ == '__main__':
    try:
        from development import development
        from service_state import setup_lock
        with development(), setup_lock():
            prepare()
    except (OSError, EOFError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error} Проверьте состояние netvm-isolated перед повтором.')
