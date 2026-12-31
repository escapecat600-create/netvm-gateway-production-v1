"""Start an existing sys-firewall only as part of a requested setup or start."""
import hashlib
import json
import locations
import os
from pathlib import Path
import subprocess
import tempfile
from xml.etree import ElementTree as ET

import apply_infra as infra
import backup_freebsd as cold
import endpoint
import firewall_os
import prepare_lan as lan
import topology
from pci_audit import require


def snapshot(uuid):
    """Keep the original domain definition and flags, never the live memory."""
    xml = lan.virsh('dumpxml',uuid,'--inactive')
    root = ET.fromstring(xml)
    topology.domain(xml,cold.NAME,None)
    require(root.findtext('uuid') == uuid, 'UUID sys-firewall отличается от state')
    cold.verify_disk(root)
    disks = root.findall('devices/disk')
    seed = root.find("devices/disk[@device='cdrom']")
    with_seed = firewall_os.system().seed
    require(len(disks)==1+int(with_seed) and all(len(d.findall('source'))==1 and len(d.findall('driver'))==1
            and d.find('shareable') is None for d in disks)
            and root.find("devices/disk[@device='disk']/readonly") is None
            and ((not with_seed and seed is None) or
            (with_seed and seed is not None and seed.get('type')=='file'
            and seed.find('source').get('file')==cold.SEED and seed.find('driver').get('type')=='raw'
            and seed.find('readonly') is not None)),
            'Изменился состав дисков или ISO sys-firewall')
    require(root.get('type')=='kvm' and [item.get('dev') for item in root.findall('os/boot')]==['hd']
            and root.find('os').get('firmware','bios')=='bios'
            and all(root.find(item) is None for item in (
                'bootloader','bootloader_args','os/kernel','os/initrd','os/loader',
                'os/nvram','devices/*/boot','devices/filesystem',
                'devices/disk/dataStore','devices/disk/backingStore/source',
                '{http://libvirt.org/schemas/domain/qemu/1.0}commandline')),
            'Неожиданный источник загрузки sys-firewall')
    return xml


def flags(uuid):
    info = lan.run('sudo','env','LC_ALL=C','virsh','-r','-c','qemu:///system','dominfo',uuid)
    fields = dict((k.strip(),v.strip()) for k,_,v in
                  (line.partition(':') for line in info.splitlines() if ':' in line))
    require(fields.get('UUID')==uuid and fields.get('Name')==cold.NAME
            and fields.get('Persistent')=='yes' and fields.get('Managed save')=='no'
            and ((fields.get('State')=='running' and fields.get('Id','').isdecimal())
                 or (fields.get('State')=='shut off' and fields.get('Id')=='-'))
            and fields.get('Autostart') in ('enable','disable')
            and fields.get('Autostart Once','disable')=='disable',
            'Не подтверждены состояние и политика запуска sys-firewall. Проверьте virsh dominfo sys-firewall')
    return {k:fields[k] for k in ('UUID','State','Id','Autostart')}


def backup(xml, info):
    folder = Path(tempfile.mkdtemp(prefix='before-firewall-',dir=lan.ROOT/'build'))
    (folder/'sys-firewall.xml').write_text(xml)
    (folder/'policy.json').write_text(json.dumps(info))
    require((folder/'sys-firewall.xml').read_text()==xml and
            json.loads((folder/'policy.json').read_text())==info, 'Не удалось сохранить XML и политику запуска')
    print('[OK] XML и режим запуска sys-firewall сохранены',folder,flush=True)


def compare(uuid, xml, info):
    require(not os.path.lexists(cold.STATE.parent/'.terraform.tfstate.lock.info')
            and cold.power_record() is None and lan.virsh('domuuid',cold.NAME)==uuid
            and flags(uuid)==info and lan.virsh('dumpxml',uuid,'--inactive')==xml,
            'Во время проверки изменились блокировки, ВМ или XML FreeBSD')


def disable_autostart(uuid):
    info = flags(uuid)
    if info['Autostart']=='disable':
        print('[OK] Автозапуск FreeBSD уже отключён.')
        return
    xml = snapshot(uuid)
    backup(xml,info)
    compare(uuid,xml,info)
    lan.virsh('autostart',uuid,'--disable')
    compare(uuid,xml,{**info,'Autostart':'disable'})
    require(cold.NAME not in lan.virsh('list','--all','--autostart','--name').splitlines(),
            'libvirt всё ещё сообщает об автозапуске FreeBSD')
    print('[OK] Автозапуск FreeBSD отключён. Состояние питания ВМ и XML прежние.')


def check_bridges(primary_uuid=None):
    """Account for every TAP before restoring the stopped primary."""
    running = set(lan.virsh('list','--state-running','--name').splitlines())
    additional = running.intersection(node.name for node in lan.ADDITIONAL)
    guests, links, verified, nics = [], {}, {}, []
    if 'sys-net' in running:
        record = json.loads(lan.run('sudo','python3','-B',str(lan.ROOT/'scripts/sys_net_disk.py'),'--resume-info'))
        xml = lan.virsh('dumpxml','sys-net')
        root = ET.fromstring(xml)
        require(record['phase']=='started' and record['uuid']==root.findtext('uuid'),
                'Не подтверждена регистрация работающей sys-net')
        bdf = record['config']['USB_PCI_BDF']
        if len(root.findall('devices/interface')) > 1:
            links = topology.domain(xml,'sys-net',bdf,live=True)
        else:
            topology.domain(xml,'sys-net',bdf)
        guests.append(xml)
    if links:
        import parallel_domain
        import parallel_profile
        primary_uuid = primary_uuid or lan.virsh('domuuid',cold.NAME)
        for profile,binding,alpine in links.values():
            peer = parallel_profile.for_profile(profile)
            require(binding['primary_uuid']==primary_uuid, f'{peer.NAME} привязана к другой sys-firewall')
            parallel_domain.check_link(profile)
            if peer.NAME not in running:
                # Interrupted attach or shutdown. Only the registered Alpine
                # port may remain on that bridge, with no sibling LAN port.
                require(not parallel_domain.present(profile), f'Проверьте состояние {peer.NAME}')
                continue
            lan_nic,wan_nic = parallel_domain.verify_filters(profile,binding)
            nics.extend((lan_nic,wan_nic))
            verified[peer.NAME] = (profile['uuid'],binding['net_uuid'],
                                   *(nic.find('target').get('dev') for nic in (alpine,lan_nic,wan_nic)))
    require(set(verified)==additional, 'Не подтверждена связь дополнительных ВМ с sys-net')
    if links:
        topology.check_members(guests,parallel=tuple(links),extra_nics=nics)
    else:
        topology.check_members(guests)
    return verified


def ensure_running(uuid, before):
    """Called after the state, UUID, network, inventory and host routes were verified."""
    info = flags(uuid)
    if info['Autostart']!='disable':
        if firewall_os.system().seed:
            raise ValueError('Сначала выполните ./install.sh --disable-freebsd-autostart')
        raise ValueError('Включён автозапуск OpenBSD. Сверьте определение ВМ и state по STATE_MIGRATION.md.')
    if info['State']=='running':
        return False
    locations.require_no_exchange()
    print('[STEP] Проверка выключенной sys-firewall перед запуском по запросу')
    xml = snapshot(uuid)
    for flag in ('--with-snapshot','--with-checkpoint'):
        require(cold.NAME not in lan.virsh('list','--all',flag,'--name').splitlines(),
                'Обнаружены снимки или контрольные точки sys-firewall')
    ep = endpoint.deployed()
    running = lan.virsh('list','--state-running','--name').splitlines()
    peers = {}
    if any(node.name in running for node in lan.ADDITIONAL):
        peers = check_bridges(uuid)
        require(peers, 'Во время проверки изменился состав дополнительных ВМ')
        infra.check_host_address(ep)
    else:
        infra.check_free_address(ep)
    cold.check_disk_chain()
    print('[STEP] Проверка структуры QCOW2 диска sys-firewall и его базы',flush=True)
    leaks = False
    try:
        cold.check_image(cold.DISK)
    except subprocess.CalledProcessError as error:
        if error.returncode!=3:
            raise
        leaks = True
        print('[WARN] QEMU сообщил об утечках в рабочем диске sys-firewall. Проверяю базу.',flush=True)
    cold.check_image(cold.plan.base())
    if firewall_os.current() == 'openbsd':
        import admin_key
        import prepare_openbsd
        record = firewall_os.receipt(ep,admin_key.public_key().read_text())
        prepare_openbsd.verify_base(record['base_sha256'])
    backup(xml,info)
    subprocess.run([str(lan.ROOT/'scripts/backup_state.sh')],check=True)
    compare(uuid,xml,info)
    if leaks:
        subprocess.run(['sudo','python3','-I','-B',str(lan.ROOT/'scripts/qcow_recovery.py'),
                        uuid,hashlib.sha256(xml.encode()).hexdigest()],check=True)
        cold.check_disk_chain(verify_images=True)
        compare(uuid,xml,info)
    if peers:
        # A live LAN permits an independent duplicate-IP check. Neither the
        # address probe nor the registered filter alone authorizes restart.
        infra.check_host_address(ep)
        probe = subprocess.run(['sudo','arping','-D','-I',lan.BRIDGE,'-c','3','-w','5',ep.ip],timeout=30)
        require(probe.returncode==0, 'Адрес sys-firewall занят или проверка ARP завершилась ошибкой')
    require(check_bridges(uuid)==peers, 'До запуска sys-firewall изменились дополнительные ВМ или TAP')
    require(ep==endpoint.deployed() and lan.unchanged(before,lan.routes()),
            'Изменились адрес, порт или маршруты до запуска sys-firewall')
    print('[STEP] Запускаю существующую sys-firewall без автозапуска',flush=True)
    lan.virsh('start',uuid)
    require(lan.virsh('domuuid',cold.NAME)==uuid and cold.state(uuid)=='running'
            and lan.unchanged(before,lan.routes()), 'Проверьте состояние sys-firewall и маршруты после запуска')
    return True
