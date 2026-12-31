"""Read-only check of the first guest, before Alpine and Ansible."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import endpoint
import locations
import firewall_os
import time
from xml.etree import ElementTree as ET

from pci_audit import require
from topology import LAN, WAN, domain, network

BRIDGE = 'virbr-netvm'


def read(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def virsh(*args):
    return read('sudo', 'virsh', '-r', '-c', 'qemu:///system', *args)


SEED = str(locations.FREEBSD_SEED)


def seed_summary(names):
    import yaml

    host = endpoint.current().ip

    def load(name):
        text = read('sudo','xorriso','-report_about','FAILURE','-indev',SEED,
                    '-osirrox','on','-concat','pipe','+','/usr/bin/cat','+','/'+name,'--')
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError:
            print(f'[WARN] {name}: ошибка разбора YAML, содержимое скрыто.')
            return None

    user = load('user-data')
    commands = user.get('runcmd') if isinstance(user,dict) else None
    if isinstance(commands,list):
        for nic, addr in [('vtnet0', host), ('vtnet1','10.137.1.2')]:
            found = any(isinstance(c,str) and f'ifconfig_{nic}="inet {addr} ' in c for c in commands)
            print(f'[ISO] runcmd {nic} {addr}:', 'найдено' if found else 'нет')
    else:
        print('[WARN] Нет списка runcmd в user-data.')
    if 'network-config' in names:
        cfg = load('network-config')
        if not cfg:
            print('[ISO] network-config без настроек.')
        else:
            def matches(nic, address):
                try:
                    return cfg['ethernets'][nic]['addresses'] == [address+'/24']
                except (TypeError,KeyError):
                    return False
            print('[ISO] network-config содержит адрес LAN:', matches('vtnet0',host),
                  'адрес WAN:', matches('vtnet1','10.137.1.2'))


def wait_port(path, expected, timeout=45):
    deadline = time.monotonic() + timeout
    while True:
        bridge = (path/'master').resolve(strict=True).name
        require(bridge == expected, f'{path.name}: мост {bridge}, ожидался {expected}.')
        state = (path/'brport/state').read_text().strip()
        if state == '3':
            return
        require(state in ('0','1','2') and time.monotonic() < deadline,
                f'{path.name}: мост {bridge}, состояние порта {state}, ожидалось forwarding (3).')
        print(f'[WAIT] {path.name}: состояние {state}, ожидаю forwarding.')
        time.sleep(2)


def inspect_xml(xml):
    root = ET.fromstring(xml)
    for nic in root.findall('devices/interface'):
        target = nic.find('target')
        require(target is not None, 'Отсутствует активный TAP.')
        dev = target.attrib['dev']
        require(re.fullmatch(r'[a-zA-Z0-9_.-]+', dev) and dev not in ('.','..'), 'Некорректное имя TAP.')
        path = Path('/sys/class/net') / dev
        bridge = (path/'master').resolve(strict=True).name
        mac = nic.find('mac').attrib['address']
        print(f'[NIC] {dev} → {bridge}, MAC гостя {mac}, '
              f'от гостя {(path/"statistics/rx_packets").read_text().strip()} пакетов')
        expected = BRIDGE if nic.find('source').get('network') == LAN else 'virbr-netwan'
        wait_port(path, expected)
    disks = root.findall('devices/disk')
    if not firewall_os.system().seed:
        require(len(disks)==1 and disks[0].get('device')=='disk','OpenBSD требует один диск без ISO')
        print('[DISK] OpenBSD без cloud-init.')
        return
    seed = [d for d in disks if d.find(f"source[@file='{SEED}']") is not None]
    require(len(seed) == 1, 'В live XML нет ожидаемого диска cloud-init.')
    print('[ISO] sys-firewall-seed.iso подключён, тип', seed[0].get('device'))
    if shutil.which('blkid'):
        label = read('sudo','blkid','-p','-s','LABEL','-o','value',SEED)
        require(label.lower() == 'cidata', 'Неожиданная метка диска NoCloud.')
        print('[ISO] Метка CIDATA подтверждена.')
    if shutil.which('xorriso'):
        listing = read('sudo','xorriso','-report_about','FAILURE','-indev',SEED,'-ls','/')
        names = {line.strip().strip("'").lstrip('/') for line in listing.splitlines()}
        require({'user-data','meta-data'} <= names, 'Проверьте user-data и meta-data на диске NoCloud.')
        print('[ISO] user-data и meta-data найдены. network-config:',
              'есть' if 'network-config' in names else 'отсутствует')
        seed_summary(names)


def arp_probe(mac, host):
    if not shutil.which('arping'):
        print('[WARN] Нет arping. Используется таблица соседей.')
        return
    # Match the LAN source already verified by probe() and pinned by nwfilter.
    # The independent pre-launch duplicate address check still uses -D.
    result = subprocess.run(['sudo','arping','-I',BRIDGE,'-s',endpoint.HOST,'-c','3','-w','5',host],
                            capture_output=True, text=True, timeout=15)
    addresses = {s.lower() for s in re.findall(r'\[([a-fA-F0-9:]{17})\]', result.stdout)}
    if result.returncode == 1 and not addresses:
        require(not (result.stderr or '').strip(),
                'Не удалось выполнить sudo arping. Проверьте права sudo и интерфейс LAN.')
        raise NotReady(f'Нет ответа ARP от {host} на {BRIDGE}. SSH пока не проверялся.')
    require(result.returncode == 0 and addresses, f'Ошибка arping: {result.stderr.strip() or result.stdout.strip()}')
    require(addresses == {mac}, f'ARP: ожидался {mac}, ответили {sorted(addresses)}. SSH отменён.')
    print('[OK] Прямой ответ ARP от ожидаемого MAC.')


def guest():
    active = virsh('net-list', '--name').splitlines()
    for name in (LAN, WAN):
        require(name in active, f'{name} не активна')
        network(virsh('net-dumpxml', name), name)
    require('sys-firewall' in virsh('list','--state-running','--name').splitlines(),
            'sys-firewall не в состоянии running')
    xml = virsh('dumpxml', 'sys-firewall')
    domain(xml, 'sys-firewall', None)
    inspect_xml(xml)
    mac = ET.fromstring(xml).find('devices/interface/mac')
    require(mac is not None, 'Не найден MAC LAN в XML')
    print('[OK] sys-firewall работает, XML сетей и обе сетевые карты проверены.')
    return mac.attrib['address'].lower()


class NotReady(ValueError):
    """Retry only while booting a newly created VM."""


def parse_scan(scan, host):
    lines = [line.split() for line in scan.stdout.splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    comments = sum(line.lstrip().startswith('#') for line in scan.stdout.splitlines())
    print(f'[SSH] ssh-keyscan rc={scan.returncode}, строк данных {len(lines)}, комментариев {comments}')
    if not lines:
        err = (scan.stderr or '').lower()
        for token in ('permission denied', 'operation not permitted', 'no matching',
                      'invalid option', 'unknown option', 'error in libcrypto', 'no route to host'):
            if token in err:
                raise ValueError(f'ssh-keyscan: {token}')
        if scan.returncode in (0, 1):
            raise NotReady('ssh-keyscan не получил ключ Ed25519 от TCP/22.')
    require(scan.returncode == 0 and len(lines) == 1, 'Ошибка ssh-keyscan или несколько ключей.')
    fields = lines[0]
    require(len(fields) == 3 and fields[0] in (host, f'[{host}]:22') and fields[1] == 'ssh-ed25519',
            'Неожиданный адрес, тип или формат ключа SSH.')
    return f'{host} ssh-ed25519 {fields[2]}'


def probe(mac, direct_arp=False, *, host=None):
    host = endpoint.deployed().ip if host is None else host
    route, = json.loads(read('ip','-j','-4','route','get',host))
    require(route.get('dev') == BRIDGE and route.get('prefsrc') == '10.137.0.2'
            and route.get('dst') == host and not {'gateway','via'} & route.keys(),
            'Нет прямого маршрута к гостю через LAN. SSH не проверялся.')
    if direct_arp:
        arp_probe(mac, host)
    scan = subprocess.run(['ssh-keyscan','-4','-T','5','-t','ed25519',host],
                          capture_output=True, text=True, timeout=12)
    neighbors = json.loads(read('ip','-j','-4','neigh','show','to',host,'dev',BRIDGE))
    for n in neighbors:
        print('[ARP]', n.get('state'), n.get('lladdr','нет MAC'), 'ожидался', mac)
    if not neighbors:
        print('[ARP] Таблица соседей не содержит адреса гостя.')
    require(any(n.get('dst') == host and n.get('lladdr','').lower() == mac and
                not {'FAILED','INCOMPLETE'}.intersection(n.get('state',[])) for n in neighbors),
            f'Нет подтверждения соответствия IP и MAC гостя {host}. Проверьте загрузку и LAN через консоль.')
    print('[OK] Маршрут и запись соседа соответствуют LAN гостя', host)
    line = parse_scan(scan,host)
    key = subprocess.run(['ssh-keygen','-E','sha256','-lf','-'], input=line+'\n',
                         capture_output=True, text=True, check=True, timeout=5)
    print('[OK] SSH отвечает. Отпечаток из сети:', key.stdout.split()[1])
    return line


if __name__ == '__main__':
    try:
        mac = guest()
        if sys.argv[1:] == ['--console']:
            require(sys.stdin.isatty(), 'Требуется интерактивный терминал.')
            print('Консоль sys-firewall. Для выхода нажмите Ctrl+].', flush=True)
            subprocess.run(['sudo','virsh','-c','qemu:///system','console','sys-firewall'], check=True)
        else:
            probe(mac, direct_arp=True)
            print('[INFO] Проверена доступность SSH. Отпечаток ключа сверяется отдельно через --verify-firewall.')
    except (OSError, ValueError, KeyError, IndexError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
