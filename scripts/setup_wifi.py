"""Identify a guest radio and require an empty, isolated controller before handoff."""
import json
import endpoint
import fcntl
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

import pci_audit as pci
from development import development
from pci_audit import require
import prepare_lan as lan
import profiles
import ssh_access as access
import topology
import verify_freebsd as verify
import wait_usb_adapter
import wifi_adapter as wifi

ROOT = lan.ROOT
SCRIPTS = ROOT/'scripts'


def candidates():
    result = {}
    for device in pci.PCI.iterdir():
        if (device/'class').read_text().strip()!='0x0c0330':
            continue
        try:
            result[device.name] = pci.inspect(device)
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            print('[SKIP]',device.name,error)
    require(result,'Нет свободного изолированного xHCI. Рабочий адаптер оставьте на месте.')
    return result


def usb_path(port, root):
    require(re.fullmatch(r'\d+-[1-9]\d*:\d+\.\d+',port),'Подключите адаптер напрямую, без USB-хаба')
    path = (root/port).resolve(strict=True)
    require(re.fullmatch(r'usb\d+',path.parents[1].name),'Не удалось установить корневой порт')
    return path


def controller(port, available, root=wifi.USB):
    bdf = usb_path(port, root).parents[2].name
    require(bdf in available, f'{bdf} не был свободным проверенным xHCI до подключения')
    return available[bdf]


def routes(before):
    current = lan.routes()
    require(lan.unchanged(before,current),
            'Путь выхода изменился. Проверьте подключения до извлечения адаптера.')
    return current


def usb_children(device):
    return [child for root in device.iterdir() if re.fullmatch(r'usb\d+', root.name)
            for child in root.iterdir() if re.fullmatch(r'\d+-\d+', child.name)]


def attached(selector, table):
    """Inspect an occupied controller only to identify it. pci.check still needs it empty."""
    rows = [row for row in wifi.interfaces(wifi.USB)
            if selector == row[0] or selector in row[3] or selector.upper() == row[2]]
    require(len(rows) == 1, 'Нужен один подключённый адаптер. См. ./install.sh --list-adapters')
    port, alias, _, names, _ = rows[0]
    path = usb_path(port, wifi.USB)
    device = path.parents[2]
    require((pci.PCI/device.name).samefile(device) and (device/'class').read_text().strip()=='0x0c0330'
            and (device/'driver').resolve(strict=True).name=='xhci_hcd', 'Ожидался xHCI под управлением Fedora')
    group = (device/'iommu_group').resolve(strict=True)
    require([p.resolve(strict=True) for p in (group/'devices').iterdir()] == [device],
            'В группе IOMMU есть другие устройства')
    require(usb_children(device) == [path.parent], 'На xHCI есть другие устройства. Не извлекайте рабочий адаптер.')
    net = wait_usb_adapter.NET
    require(len(names)==1 and (net/names[0]/'phy80211').exists(),
            'Fedora не подтвердила интерфейс Wi-Fi. Повторите без --adapter с подключением по запросу.')
    name = names[0]
    require((net/name/'device').resolve(strict=True)==path and
            all(n.name==name or not n.resolve(strict=True).is_relative_to(device) for n in net.iterdir()),
            'На этом xHCI обнаружен другой сетевой интерфейс')
    link, = json.loads(lan.run('ip','-j','addr','show','dev',name))
    require(link['ifname']==name and link['operstate']=='DOWN' and 'LOWER_UP' not in link['flags']
            and ('UP' not in link['flags'] or (net/name/'carrier').read_text().strip()=='0')
            and 'master' not in link and not (net/name/'master').is_symlink() and link['addr_info']==[],
            'У адаптера есть соединение, адрес или master. Не извлекайте его.')
    require(lan.defaults(table) and all(route.get('dev')!=name and
            all(hop.get('dev')!=name for hop in route.get('nexthops', []))
            for family in ('-4','-6') for route in table[family]) and
            all(p['dev']!=name for info in lan.paths(table).values() for p in info['paths'].values()),
            'Маршруты не подтверждают, что адаптер свободен. Не извлекайте его.')
    pci_id, location = pci.identity(device)
    entry = dict(USB_PCI_BDF=device.name, USB_PCI_ID=pci_id,
                 USB_IOMMU_GROUP=group.name, USB_PCI_PATH=location)
    return port, alias, entry, (path.parent/'devnum').read_text().strip(), name


def resume_adapter(record, before):
    """After reboot Fedora may own the guest radio again. Never detach it in software."""
    entry = profiles.current_entry()
    bdf = entry['USB_PCI_BDF']
    require(entry == record['config'], 'Профиль PCI отличается от регистрации sys-net. См. PCI_RECOVERY.md')
    children = usb_children((pci.PCI/bdf).resolve(strict=True))
    if not children:
        return
    require(len(children) == 1 and record['phase'] in ('started','registered'),
            'Контроллер занят или регистрация не завершена. Не извлекайте устройства.')
    xml = lan.virsh('dumpxml','sys-net','--inactive')
    topology.domain(xml,'sys-net',bdf)
    require(ET.fromstring(xml).findtext('uuid') == record['uuid'], 'Изменился UUID sys-net')
    selected = (ROOT/'build/sys-net-selected').read_text().strip()
    require(re.fullmatch('[a-f0-9]{64}',selected), 'Не определена сборка Alpine')
    stage = ROOT/'build/sys-net-stages'/selected
    checksum = (stage/'checksums').read_text().splitlines()[0].split()
    require(checksum == [record['sha256'],'sys-net.qcow2'], 'Выбранная сборка отличается от регистрации sys-net')
    expected = (stage/'adapter.alias').read_text().strip()
    matches = [(port,vid) for port,alias,vid,*_ in wifi.interfaces(wifi.USB)
               if port.split(':')[0] == children[0].name and alias == expected]
    require(len(matches)==1, 'Не удалось опознать гостевой адаптер на выбранном xHCI. Не извлекайте устройства.')
    port,vid = matches[0]
    initial = attached(port,routes(before))
    require(initial[1:3] == (expected,entry), 'Изменился адаптер или его контроллер')
    time.sleep(3)
    require(lan.virsh('domstate','sys-net')=='shut off' and profiles.current_entry()==entry
            and attached(port,routes(before))==initial, 'Изменились ВМ, профиль или адаптер. Не извлекайте устройства.')
    print(f'[PCI] sys-net выключена. Выньте только гостевой адаптер {vid} ({initial[4]}, {port} → {bdf}). '
          'Рабочий адаптер оставьте на месте. Ожидание до 90 с.',flush=True)
    wait_usb_adapter.removed(port,wifi.USB)
    routes(before)
    pci.check(entry)


def stage(adapter=None, baseline=None):
    before = lan.routes() if baseline is None else baseline
    if adapter is None:
        print('[STEP] Поиск пустого контроллера и ожидание отдельного адаптера')
        available = candidates()
        port = wait_usb_adapter.wait()
        entry = controller(port,available)
        alias = wifi.select(port)
    else:
        print('[STEP] Проверка отдельного адаптера, его контроллера и маршрутов Fedora')
        initial = attached(adapter, routes(before))
        port, alias, entry, _, _ = initial
        time.sleep(3)
    current = routes(before)
    if adapter is not None:
        require(attached(adapter, current)==initial,'Адаптер переподключился. Повторите проверку.')
    print(f'[PCI] {port} → {entry["USB_PCI_BDF"]}. Проверка драйвера и сборка Alpine')
    subprocess.run(['bash',str(SCRIPTS/'stage_sys_net.sh'),port],check=True)
    selected = (ROOT/'build/sys-net-selected').read_text().strip()
    require(re.fullmatch('[a-f0-9]{64}',selected) and
            (ROOT/'build/sys-net-stages'/selected/'adapter.alias').read_text().strip()==alias,
            'Выбранная сборка изменилась')
    current = routes(before)
    if adapter is not None:
        require(attached(adapter, current)==initial,'Адаптер изменился во время сборки. Не извлекайте его.')
    else:
        require(wifi.select(port)==alias and controller(port,available)==entry,'Адаптер изменился во время сборки')
        # A newly inserted radio can acquire a secondary address without changing default routes.
        if (wifi.USB/port/'net').is_dir():
            require(attached(port,current)[:3]==(port,alias,entry),'Проверьте новый адаптер и контроллер')
    bdf = entry['USB_PCI_BDF']
    print(f'[PCI] {port} → {bdf}. Выньте только новый адаптер. Ожидание до 90 с.')
    wait_usb_adapter.removed(port,wifi.USB)
    routes(before)
    pci.check(entry)
    pci.enroll(bdf)
    if baseline is not None:
        routes(baseline)
    fields = ' '.join(entry[k] for k in profiles.FIELDS)
    subprocess.run([str(SCRIPTS/'build_sys_net.sh')],check=True,
                   env=dict(os.environ,NETVM_EXPECT_STAGE=selected,NETVM_EXPECT_PCI=fields))
    routes(before)


def launch(state, guests, directory):
    """Keep the saved profile locked while libvirt checks the same two guests."""
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'),'Нужна локальная консоль')
    with development(), (profiles.STORE/'lock').open('rb') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('Профили обновляются. Повторите проверку.') from error
        saved = profiles.read_state(directory/'profiles.json',profiles.machine())
        entry = profiles.current_entry()
        require(entry==saved['profiles'].get(saved['active']), 'Профиль PCI изменился после резервирования')
        subprocess.run(['sudo','python3','-B',str(SCRIPTS/'topology.py'),state,
                        guests['sys-firewall'],guests['sys-net'],*(entry[k] for k in profiles.FIELDS)],check=True)


def connect_wifi(guests,network,baseline,*,prompt_adapter):
    try:
        access.main(['wifi'],wait_radio=True,options={'wifi':network},expected=guests,
                    prompt_adapter=prompt_adapter)
        return
    except access.SavedWifiUnavailable as error:
        if network is not None or baseline is None:
            raise
        print(f'[WARN] {error}',flush=True)
    # The observer and its SSH connection have exited. Don't keep an event
    # stream running while waiting for input, or repeat a mutating request.
    import cli_options
    routes(baseline)
    choice = cli_options.prompt_wifi()
    routes(baseline)
    print('[STEP] Повторная сверка ВМ и подключение к новой сети без перезапуска',flush=True)
    access.main(['wifi'],options={'wifi':choice},expected=guests)


def provision(network=None, *, adapter=None, baseline=None, firewall_uuid=None):
    print('[STEP] Сверка ключа sys-firewall и состояния sys-net')
    ep = endpoint.deployed()
    verify.main(persistent=True,expected_uuid=firewall_uuid)
    fw_id, _, fw = access.pinned('sys-firewall',ep.ip)
    require(fw_id and (firewall_uuid is None or fw_id==firewall_uuid),
            'После проверки SSH изменился UUID sys-firewall')
    require(fw,'Сначала подтвердите ключ sys-firewall через PIN')
    registered = 'sys-net' in lan.virsh('list','--all','--name').splitlines()
    if not registered:
        require(network is not None,'Нет зарегистрированной sys-net. Сначала настройте Wi-Fi через --dev')
        stage(adapter,baseline)
    else:
        require(adapter is None,'sys-net уже зарегистрирована. Повторите без --adapter, не меняя контроллер.')
        print('[INFO] sys-net уже зарегистрирована. Повторная сборка пропущена.')
    guests = {'sys-firewall':fw_id, 'sys-net':lan.virsh('domuuid','sys-net')}
    require(guests['sys-net'] and guests['sys-net']!=fw_id, 'Некорректный UUID sys-net')
    state = lan.virsh('domstate',guests['sys-net'])
    require(state in ('running','shut off'),'Неожиданное состояние sys-net')
    if state=='shut off':
        disk = ('sudo','python3','-B',str(SCRIPTS/'sys_net_disk.py'))
        if baseline is not None:
            routes(baseline)
            if registered:
                record = json.loads(lan.run(*disk,'--resume-info'))
                require(record['uuid']==guests['sys-net'],'UUID sys-net отличается от регистрации. Не извлекайте адаптер.')
                resume_adapter(record,baseline)
        subprocess.run([str(SCRIPTS/'preflight.sh')],check=True)
        phase = lan.run(*disk,'--phase')
        if phase=='pending':
            require(network is not None, 'Регистрация sys-net не завершена. Проверьте PCI_RECOVERY.md до запуска.')
            subprocess.run([str(SCRIPTS/'build_sys_net.sh')],check=True)
        else:
            require(phase in ('registered','starting','started'),'Неизвестное состояние регистрации sys-net')
    subprocess.run([str(SCRIPTS/'backup_state.sh')],check=True)
    directory = Path(tempfile.mkdtemp(prefix='before-pci-',dir=ROOT/'build'))
    for name, uuid in guests.items():
        xml = lan.virsh('dumpxml',name,'--inactive')
        require(ET.fromstring(xml).findtext('uuid')==uuid, f'При резервировании изменился UUID {name}')
        (directory/(name+'.xml')).write_text(xml)
    profiles.execute('backup',file=directory/'profiles.json')
    if state=='shut off':
        before = lan.routes()
        require(lan.defaults(before),'Нет исходного пути выхода до передачи PCI')
        (directory/'routes.json').write_text(json.dumps(before))
    print('[OK] Снимок перед запуском сохранён',directory)
    require(ep == endpoint.deployed(), 'Изменились адрес или порт sys-firewall до передачи PCI')
    if baseline is not None:
        routes(baseline)
    print(f'[STEP] Проверка стека и PCI. Исходное состояние sys-net — {state}')
    launch(state,guests,directory)
    if state=='shut off':
        # A local user and the root launcher may have different policy routes.
        require(lan.unchanged(before,lan.routes()),
                'Изменился путь выхода пользователя после передачи PCI. Не подключайте адаптер. См. PCI_RECOVERY.md')
        print('[PCI] Оставьте порт пустым до приглашения. Проверяю доступ к Alpine.',flush=True)
    else:
        print('[PCI] sys-net работает. Оставьте гостевой адаптер подключённым. Ожидаю SSH Alpine.')
    connect_wifi(guests,network,baseline,prompt_adapter=state=='shut off')
    # DEPRECATED. print('Настройте Wi-Fi в панели. После подключения выполните ./scripts/configure_gateway.sh')
    if baseline is not None:
        routes(baseline)
    else:
        print('После подключения выполните ./scripts/configure_gateway.sh')
    return guests
