"""Validate the exact v1 libvirt wiring before starting a domain."""
import os
from itertools import chain
import locations
from pathlib import Path
import sys_net_disk as disk
import pci_sleep
import subprocess
import sys
import xml.etree.ElementTree as ET

from check_autostart import check_autostart
from pci_audit import check, confirm_controller, require
from recovery import check_connectivity

LAN, WAN = 'netvm-isolated', 'netvm-wan'


def virsh(*args):
    return subprocess.check_output(['virsh', '-c', 'qemu:///system', *args],
                                   env=dict(os.environ, LC_ALL='C'), text=True, timeout=45).strip()


def network(xml, name):
    root = ET.fromstring(xml)
    bridge = 'virbr-netvm' if name == LAN else 'virbr-netwan'
    require(root.findtext('name') == name and root.find('bridge[@name="%s"]' % bridge) is not None,
            f'{name}: wrong bridge')
    # libvirt serializes isolated networks with no forward element.
    require(root.find('forward') is None or root.find('forward').get('mode') == 'none',
            f'{name}: forwarding enabled')
    require(root.find('.//dhcp') is None, f'{name}: DHCP enabled')
    ips = root.findall('ip')
    if name == LAN:
        require(len(ips) == 1 and ips[0].get('address') == '10.137.0.2' and
                (ips[0].get('prefix') == '24' or ips[0].get('netmask') == '255.255.255.0'),
                'Wrong LAN address')
    else:
        require(not ips, 'Host address on WAN')


def check_guest_power(root):
    """Keep legacy XML without <pm> usable. Never accept an explicit S3/S4 opt-in."""
    for mode, state in (('suspend-to-mem', 'S3'), ('suspend-to-disk', 'S4')):
        settings = root.findall('pm/' + mode)
        require(not settings or len(settings) == 1 and settings[0].get('enabled') == 'no',
                f'{root.findtext("name")}: в XML узла требуется {mode} enabled=no ({state})')


def domain(xml, name, bdf, *, live=False):
    root = ET.fromstring(xml)
    check_guest_power(root)
    net = name == 'sys-net'
    interfaces = root.findall('devices/interface')
    expected = [WAN] if net else [LAN, WAN]
    peers = {}
    if net and live and len(interfaces)>1:
        import parallel_domain
        peers = parallel_domain.alpine_peers(root)
        expected.extend(peers)
    require(root.findtext('name') == name and len(interfaces) == len(expected), f'{name}: NIC count')
    for nic, target in zip(interfaces, expected):
        require(nic.get('type') == 'network' and
                nic.find(f'source[@network="{target}"]') is not None and
                nic.find('model[@type="virtio"]') is not None, f'{name}: expected {target}')
    require(root.find('devices/redirdev') is None, f'{name}: USB redirection forbidden')
    devices = root.findall('devices/hostdev')
    require(len(devices) == int(net), f'{name}: unexpected hostdev count')
    if net:
        disks = root.findall('devices/disk')
        require(len(disks)==1, 'Expected one sys-net disk')
        drive = disks[0]
        require(drive.get('device')=='disk' and drive.get('type')=='file'
                and len(drive.findall('source'))==1
                and drive.find('source').get('file')==str(disk.DISK)
                and drive.find('driver[@type="qcow2"][@name="qemu"]') is not None
                and drive.find('target[@dev="vda"][@bus="virtio"]') is not None
                and all(drive.find(x) is None for x in ('readonly','shareable','backingStore/source','dataStore'))
                and all(root.find(x) is None for x in ('os/kernel','os/initrd','os/loader','devices/filesystem'))
                and not root.findall('{http://libvirt.org/schemas/domain/qemu/1.0}commandline'),
                'Unexpected sys-net boot source')
        dev = devices[0]
        require(dev.get('type') == 'pci' and dev.get('managed') == 'yes', 'Expected managed PCI')
        addr = dev.find('source/address')
        require(addr is not None, 'Missing PCI source')
        actual = '%04x:%02x:%02x.%x' % tuple(int(addr.attrib[k], 0)
                                             for k in ('domain', 'bus', 'slot', 'function'))
        require(actual == bdf, f'VM PCI {actual} differs from {bdf}. Back up and review XML.')
    return peers


def check_members(running, sysfs=Path('/sys/class/net'), *, parallel=False, extra_nics=()):
    networks = {LAN:'virbr-netvm', WAN:'virbr-netwan'}
    if parallel:
        from parallel_profile import NODES
        extra = {p.LINK:p.BRIDGE for p in NODES.values()}
        for link in parallel:
            require(link in extra,'Неизвестный мост дополнительного шлюза')
            networks[link] = extra[link]
    expected = {bridge:set() for bridge in networks.values()}
    nics = (nic for xml in running for nic in ET.fromstring(xml).findall('devices/interface'))
    seen = set()
    for nic in chain(nics, extra_nics):
        bridge = nic.find('source').get('bridge')
        target = nic.find('target')
        require(bridge in expected and target is not None and target.get('dev'),
                'Missing live bridge or TAP')
        require(bridge == networks.get(nic.find('source').get('network')),
                'Live bridge mismatch')
        require(target.get('dev') not in seen, 'TAP принадлежит двум интерфейсам')
        seen.add(target.get('dev'))
        expected[bridge].add(target.get('dev'))
    for bridge, taps in expected.items():
        actual = {p.name for p in (sysfs/bridge/'brif').iterdir()}
        require(actual == taps, f'{bridge}: expected {sorted(taps)}, found {sorted(actual)}')


def live_members(*, complete=False, expected=None):
    """During staged boot partial membership is expected. Cutover requires both guests."""
    running, identities = [], {}
    peers = {}
    taps = set()
    for name, networks in (('sys-net', (WAN,)), ('sys-firewall', (LAN, WAN))):
        state = virsh('domstate',name)
        if state != 'running':
            require(not complete, f'{name}: {state}')
            continue
        xml = virsh('dumpxml',name)
        running.append(xml)
        root = ET.fromstring(xml)
        uid = root.findtext('uuid')
        require(root.findtext('name') == name and uid and uid not in identities.values(),
                f'{name}: invalid guest identity')
        identities[name] = uid
        interfaces = root.findall('devices/interface')
        if name=='sys-net' and len(interfaces)>1:
            import parallel_domain
            peers = parallel_domain.alpine_peers(root)
            networks = (*networks,*peers)
        if not complete:
            continue
        require(len(interfaces)==len(networks), f'{name}: NIC count changed')
        for nic,network_name in zip(interfaces,networks):
            target = nic.find('target')
            require(nic.get('type')=='network' and nic.find('model[@type="virtio"]') is not None
                    and nic.find(f'source[@network="{network_name}"]') is not None
                    and nic.find('link[@state="down"]') is None and target is not None
                    and target.get('dev') and target.get('dev') not in taps, f'{name}: invalid or down NIC')
            taps.add(target.get('dev'))
    if expected is not None:
        require(expected==identities,'Сменились UUID работающих ВМ')
    for profile,binding,_ in peers.values():
        from parallel_profile import for_profile
        p = for_profile(profile)
        require(identities.get('sys-firewall')==binding['primary_uuid']
                and virsh('domstate',p.NAME)=='running',f'Неполная схема {p.NAME}. Проверьте ./netvm parallel stop --node {p.NAME}')
        xml = virsh('dumpxml',p.NAME)
        parallel_domain.guest(ET.fromstring(xml),profile,binding)
        running.append(xml)
    if peers:
        check_members(running,parallel=tuple(peers))
    else:
        check_members(running)
    return identities


def reconcile_running(config):
    bdf = config['USB_PCI_BDF']
    xml = virsh('dumpxml','sys-net','--inactive')
    active = virsh('dumpxml','sys-net')
    domain(xml,'sys-net',bdf)
    domain(active,'sys-net',bdf,live=True)
    uuid = ET.fromstring(xml).findtext('uuid')
    require(uuid and ET.fromstring(active).findtext('uuid')==uuid,'Разные UUID sys-net')
    record = disk.verified(uuid,config,running=True,reconcile=True)
    check(config,running=True)
    live_members()
    require(virsh('domstate',uuid)=='running' and virsh('dumpxml',uuid,'--inactive')==xml,
            'Состояние sys-net изменилось. Нужна локальная сверка')
    if record['phase']=='starting':
        disk.save(dict(record,phase='started'))
        print('[OK] Первый запуск подтверждён без перезапуска sys-net.')


def check_host_after_pci(before):
    import prepare_lan as lan
    print('[STEP] Сверяю пути выхода Fedora и прямой HTTPS после передачи PCI.', flush=True)
    try:
        require(lan.unchanged(before,lan.routes()), 'Путь выхода изменился')
        try:
            check_connectivity(recovering=False)
        except RuntimeError as error:
            raise ValueError('DNS/HTTPS Fedora не подтверждены') from error
        require(lan.unchanged(before,lan.routes()), 'Путь выхода изменился при проверке HTTPS')
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as error:
        raise ValueError(f'{error}. Остановка после передачи PCI. Не подключайте новый адаптер. '
                         'Сверьте исходную сеть с локальной консоли по PCI_RECOVERY.md. '
                         'Не перезапускайте sys-net и не сбрасывайте контроллер.') from error
    print('[OK] После передачи PCI пути выхода Fedora сохранены, прямой HTTPS подтверждён.',flush=True)


def start_alpine(config, identities, net_uuid):
    locations.require_no_exchange()
    name = 'sys-net'
    bdf = config['USB_PCI_BDF']
    require(name not in virsh("list", "--all", "--with-managed-save", "--name").splitlines(),
            'Managed save exists')
    check(config)
    import prepare_lan as lan
    before = lan.routes()
    require(lan.defaults(before),'Нет исходного пути выхода до передачи PCI')
    current = virsh('dumpxml',name,'--inactive')
    domain(current,name,bdf)
    require(ET.fromstring(current).findtext('uuid')==net_uuid and virsh('domstate',name)=='shut off',
            'Перед подтверждением PCI изменились UUID или состояние sys-net')
    confirm_controller(bdf, 'Передать весь пустой контроллер гостю Alpine (sys-net)? '
                       'Все его порты станут недоступны Fedora. Нужны локальная консоль и копия XML.')
    record = disk.verified(net_uuid, config,reconcile=True,recovery_xml=current)
    print('[WIFI] Режим MAC wlan0 перед запуском WPA —',disk.radio_mode(record),flush=True)
    check_connectivity(recovering=False)
    require(not {'sys-net','sys-firewall'}.intersection(
        virsh('list','--all','--autostart','--name').splitlines()), 'Включён автозапуск ВМ')
    require(name not in virsh('list','--all','--with-managed-save','--name').splitlines(), 'Managed save exists')
    check_autostart()
    live_members(expected=identities)
    require(current == virsh('dumpxml',name,'--inactive'), 'XML changed during confirmation')
    require(virsh('domstate',name)=='shut off' and disk.identity(disk.DISK)==record['file'],
            'Guest state or disk changed')
    check(config)
    print('[STEP] Запуск проверенной ВМ',name,file=sys.stderr,flush=True)
    require(lan.unchanged(before,lan.routes()),'Путь выхода изменился до передачи PCI')
    check(config)
    pci_sleep.ensure(net_uuid,bdf)
    require(virsh('domstate',name)=='shut off' and current==virsh('dumpxml',name,'--inactive')
            and disk.identity(disk.DISK)==record['file'], 'Изменились ВМ или диск при получении запрета сна')
    check(config)
    pci_sleep.verify(net_uuid,bdf)
    if record['phase']=='registered':
        disk.save(dict(record,phase='starting'))
    try:
        virsh('start', record['uuid'])
        reconcile_running(config)
    except (OSError,ValueError,subprocess.SubprocessError,ET.ParseError) as error:
        print(f'[FAIL] Запуск sys-net не подтверждён: {error}',file=sys.stderr,flush=True)
        raise ValueError(f'{error}. Исход запуска требует сверки. Повторите start_stack.sh без сброса PCI') from error
    finally:
        # A timeout from libvirt does not prove that the controller stayed on the host.
        check_host_after_pci(before)


def verify(config, *, initial_state=None, expected=None):
    start = initial_state is not None
    names = ('sys-net', 'sys-firewall')
    if start:
        require(initial_state in ('shut off','running') and expected and set(expected)==set(names)
                and all(expected.values()) and len(set(expected.values()))==2,
                'Не подтверждены исходное состояние sys-net и UUID обеих ВМ')
    print('[STEP] Проверка автозапуска и двух сетей libvirt', file=sys.stderr, flush=True)
    check_autostart()
    bdf = config['USB_PCI_BDF']
    require(not set(names).intersection(virsh('list','--all','--autostart','--name').splitlines()),
            'Для обеих ВМ требуется отключённый автозапуск.')
    for name in (LAN, WAN):
        network(virsh('net-dumpxml', name, '--inactive'), name)
        network(virsh('net-dumpxml', name), name)
        require(name in virsh('net-list', '--name').splitlines(), f'{name} inactive')
    states = {}
    checked = {}
    for name in names:
        persistent = virsh('dumpxml', name, '--inactive')
        domain(persistent,name,bdf)
        uuid = ET.fromstring(persistent).findtext('uuid')
        require(uuid and (expected is None or expected.get(name)==uuid),f'Изменился UUID {name}')
        print('[STEP] Сверка конфигурации и состояния домена', name, file=sys.stderr, flush=True)
        state = virsh('domstate', name)
        if start and name=='sys-net':
            require(state==initial_state,'После подготовки изменилось состояние sys-net. Передача PCI отменена.')
        states[name] = state
        if state == 'running':
            active = virsh('dumpxml', name)
            domain(active, name, bdf,live=True)
            require(ET.fromstring(active).findtext('uuid')==uuid,f'Разные UUID {name}')
            checked[name] = uuid
        else:
            require(name != 'sys-firewall', 'Сначала запустите и проверьте sys-firewall через ./install.sh --start')
            require(start and state == 'shut off', f'{name}: {state}')
    if states['sys-net']=='running':
        if start:
            reconcile_running(config)
            pci_sleep.ensure(checked['sys-net'],bdf,running=True)
        else:
            disk.verified(checked['sys-net'],config,running=True)
    identities = live_members(complete=not start, expected=checked)
    if start:
        for name in names:
            require(virsh('domstate', name) == states[name],
                    f'{name}: состояние ВМ изменилось. Нужна локальная сверка.')
        if states['sys-net']=='shut off':
            start_alpine(config,identities,expected['sys-net'])
        return verify(config,expected=expected)
    check(config, running=True)
    pci_sleep.verify(checked['sys-net'],bdf)
    return identities


def main(args):
    from profiles import FIELDS, validate_profile
    initial, fw_id, net_id, *fields = args
    config = dict(zip(FIELDS,fields,strict=True))
    validate_profile(config)
    with disk.locked():
        verify(config,initial_state=initial,expected={'sys-firewall':fw_id,'sys-net':net_id})


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError, ET.ParseError) as error:
        sys.exit(f'[FAIL] {error}')
