"""Interactive first deployment of one explicitly identified saved plan."""
import argparse
import json
import os
import admin_key
import endpoint
import firewall_os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

import plan_infra as plan
import prepare_lan as lan
from pci_audit import require
from topology import WAN, domain, network

TOFU = ['sudo', 'tofu', f'-chdir={plan.INFRA}']


def verify_file(path, digest):
    require(re.fullmatch(r'/run/netvm-plan\.[a-zA-Z0-9]{8}/first\.tfplan', path),
            'Укажите точный путь из --review-infra.')
    require(re.fullmatch('[a-f0-9]{64}', digest), 'Неверный формат SHA-256.')
    folder = str(Path(path).parent)
    require(plan.run('sudo', 'stat', '-c', '%u:%a', folder) == '0:700',
            'Нужен закрытый каталог плана, созданный root.')
    plan.run('sudo', 'test', '!', '-L', path)
    plan.run('sudo', 'test', '-f', path)
    require(plan.run('sudo', 'sha256sum', path).split()[0] == digest, 'SHA-256 плана не совпадает.')


def check_free_address(pair, bridge=Path('/sys/class/net')/lan.BRIDGE):
    # Before the first domain exists this LAN must be private and empty.
    # A bridge without a carrier cannot reliably answer an ARP conflict probe.
    require(not any((bridge/'brif').iterdir()),'Есть посторонние интерфейсы на изолированной LAN.')
    check_host_address(pair)


def check_host_address(pair):
    links = json.loads(lan.run('ip','-j','-4','addr','show'))
    require(isinstance(links,list) and any(link['ifname']==lan.BRIDGE for link in links),
            'Не подтверждены интерфейсы Fedora')
    require(all(row['local']!=pair.ip for link in links for row in link['addr_info']),
            f'Адрес {pair.ip} уже используется на Fedora. Остановка до запуска ВМ.')


def preflight():
    require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled', '/etc/netvm-gateway.enabled')),
            'Требуется Development mode.')
    plan.inventory(final=True)
    require(plan.run(*TOFU, 'workspace', 'show') == 'default', 'Проверьте workspace.')
    for filename in ('terraform.tfstate', 'terraform.tfstate.backup'):
        require(not (plan.INFRA / filename).exists(), 'Есть локальный state. См. STATE_MIGRATION.md.')
    for name in ('sys-firewall.qcow2', 'sys-firewall-seed.iso'):
        target = str(Path(plan.base()).with_name(name))
        plan.run('sudo', 'test', '!', '-e', target)
        plan.run('sudo', 'test', '!', '-L', target)
    before = lan.routes()
    paths = lan.paths(before)
    require(lan.defaults(before), 'Отсутствует исходный маршрут.')
    lan.verify(before, paths)
    check_free_address(endpoint.selected(plan.ROOT))
    return before, paths


def backup(before):
    parent = plan.ROOT/'build'
    parent.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='before-apply-', dir=parent))
    (folder/'routes.json').write_text(json.dumps(before))
    (folder/'network.xml').write_text(lan.virsh('net-dumpxml', lan.LAN, '--inactive'))
    (folder/endpoint.PROFILE.name).write_bytes((plan.ROOT/endpoint.PROFILE).read_bytes())
    for path in (firewall_os.SELECTION, firewall_os.RECEIPT):
        if (plan.ROOT/path).is_file():
            (folder/path.name).write_bytes((plan.ROOT/path).read_bytes())
    inventory = plan.ROOT/'ansible/inventory.yml'
    if inventory.exists():
        (folder/'inventory.yml').write_bytes(inventory.read_bytes())
    print('Резервная копия LAN, маршрутов и имеющегося inventory:', folder)


def postcheck(before, paths, *, require_running=False):
    lan.verify(before, paths)
    require(WAN in lan.virsh('net-list','--name').splitlines(), 'netvm-wan не активна.')
    network(lan.virsh('net-dumpxml', WAN), WAN)
    network(lan.virsh('net-dumpxml', WAN, '--inactive'), WAN)
    link, = json.loads(plan.run('ip','-j','addr','show','dev','virbr-netwan'))
    require(all(a['family'] == 'inet6' and a['scope'] == 'link' for a in link['addr_info']),
            'На WAN обнаружен адрес хоста.')
    require('sys-firewall' not in lan.virsh('list','--all','--autostart','--name').splitlines(),
            'Включён автозапуск sys-firewall. Сверьте настройки libvirt и state по STATE_MIGRATION.md.')
    if require_running:
        active = lan.virsh('list','--state-running','--name').splitlines()
        require('sys-firewall' in active,
                'После создания sys-firewall не работает. Проверьте состояние ВМ и журнал libvirt.')
    else:
        active = lan.virsh('list','--name').splitlines()
    domain(lan.virsh('dumpxml', 'sys-firewall', '--inactive'), 'sys-firewall', None)
    if 'sys-firewall' in active:
        domain(lan.virsh('dumpxml', 'sys-firewall'), 'sys-firewall', None)
    print('Состояние sys-firewall:', lan.virsh('domstate', 'sys-firewall'))
    print('[OK] XML LAN/WAN и ВМ проверены, проверенные пути выхода сохранены. Загрузка гостя и SSH требуют отдельной проверки.')


def deploy(path, digest, private_display=False):
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'), 'Требуется локальная консоль.')
    verify_file(path, digest)
    key = admin_key.public_key()
    require(key.suffix == '.pub' and key.is_file(), 'Не найден публичный SSH-ключ.')
    plan.run('ssh-keygen','-lf',str(key))
    data = json.loads(plan.run(*TOFU, 'show', '-json', path))
    plan.review(data)
    pair = plan.check_parameters(data, key.read_text(),new=True)
    before, paths = preflight()
    backup(before)
    print('Проверьте план локально. Не публикуйте его полный вывод.', flush=True)
    if private_display:
        with open('/dev/tty','w') as console:
            subprocess.run([*TOFU,'show','-no-color',path],stdout=console,stderr=console,check=True)
    else:
        subprocess.run([*TOFU,'show','-no-color',path], check=True)
    print('SHA-256:', digest)
    print('Будут созданы netvm-wan с автозапуском, диск и sys-firewall. Обновится inventory.')
    print('ОС sys-firewall:',firewall_os.system(plan.ROOT).name)
    print('sys-firewall запустится при создании. Автозапуск ВМ при загрузке хоста выключен.')
    require(input('План проверен, локальное восстановление готово. Для применения введите APPLY: ') == 'APPLY',
            'Отменено до применения.')
    latest, latest_paths = preflight()
    require(lan.defaults(before) == lan.defaults(latest) and paths == latest_paths,
            'Сеть изменилась после проверки.')
    require(plan.check_parameters(data,key.read_text(),new=True)==pair,'Изменились адрес или порт SOCKS')
    verify_file(path, digest)
    try:
        subprocess.run([*TOFU,'apply','-input=false','-no-color',path], check=True)
        print('[OK] OpenTofu завершил применение. Проверяю результат.', flush=True)
        postcheck(before, paths, require_running=True)
        require(endpoint.deployed()==pair,'После apply адрес или порт SOCKS отличается от плана')
    except BaseException:
        print('[WARN] Ресурсы могли быть созданы. Сохраните state, не повторяйте apply и не удаляйте ВМ.', file=sys.stderr)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('path')
    parser.add_argument('digest')
    args = parser.parse_args()
    try:
        from development import development
        from service_state import setup_lock
        with development(), setup_lock():
            deploy(args.path, args.digest)
    except (OSError, EOFError, ValueError, KeyError, TypeError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
