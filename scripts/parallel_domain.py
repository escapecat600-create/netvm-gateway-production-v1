"""Transient development guest and private L2. The caller owns the transition lock."""
import os
from pathlib import Path
import re
import tempfile
import time
from uuid import UUID, uuid5
import xml.etree.ElementTree as ET

import parallel_filter as filters
import parallel_profile as profiles
from pci_audit import require


LAN = 'netvm-isolated'
ALIAS = profiles.OPENBSD.ALIAS
BRIDGES = {LAN:'virbr-netvm', **{g.LINK:g.BRIDGE for g in profiles.NODES.values()}}
SYS_NET = Path('/sys/class/net')


def virsh(*args):
    # prepare_lan imports topology, which also uses the pure validators below.
    from prepare_lan import virsh as command
    return command(*args)


def _submit(xml, *args, flag='--validate'):
    with tempfile.TemporaryDirectory(prefix='netvm-domain-') as folder:
        path = Path(folder)/'spec.xml'
        path.write_text(xml)
        virsh(*args,str(path),flag)


def network_id(uid,p=profiles.OPENBSD):
    return str(uuid5(UUID(uid),p.LINK))


def _network_xml(profile):
    p = profiles.for_profile(profile)
    uid = profile['uuid']
    return f"""<network>
  <name>{p.LINK}</name><uuid>{network_id(uid,p)}</uuid>
  <bridge name="{p.BRIDGE}" stp="off" delay="0" zone="drop"/>
  <mac address="{profiles.mac(uid,'bridge')}"/>
  <dns enable="no"/>
</network>"""


def network(root, profile):
    expected = ET.fromstring(_network_xml(profile))
    require(root.tag=='network' and set(root.attrib)<={'connections','ipv6'}
            and root.get('ipv6','no')=='no' and len(root)==len(expected)
            and all(len(root.findall(n.tag))==1 and not len(root.find(n.tag))
                    and root.find(n.tag).attrib==n.attrib and root.findtext(n.tag)==(n.text or '')
                    for n in expected), 'Изменена изолированная сеть дополнительной ВМ')


def _present(kind, name, uid):
    # Check both namespaces. In particular virsh create can run an existing
    # persistent domain with different, one-time XML.
    command = kind+'list'
    by_name = name in virsh(command,'--all','--name').splitlines()
    by_id = uid in virsh(command,'--all','--uuid').splitlines()
    if not by_name and not by_id:
        return False
    require(by_name and by_id and virsh('net-uuid' if kind else 'domuuid',name)==uid
            and uid in virsh(command,'--transient','--uuid').splitlines(),
            f'Имя или UUID {name} заняты другим объектом либо найдена постоянная конфигурация')
    return True


def present(profile):
    p = profiles.for_profile(profile)
    return _present('',p.NAME,profile['uuid'])


def linked(profile):
    p = profiles.for_profile(profile)
    return _present('net-',p.LINK,network_id(profile['uuid'],p))


def check_link(profile):
    uid = network_id(profile['uuid'],profiles.for_profile(profile))
    require(linked(profile),'Нет временной сети дополнительной ВМ')
    root = ET.fromstring(virsh('net-dumpxml',uid))
    network(root,profile)
    return root


def ensure_link(profile, *, acquired=None):
    """With a callback, only create a new link. Never adopt another run's."""
    p = profiles.for_profile(profile)
    if not linked(profile):
        require(not os.path.lexists(SYS_NET/p.BRIDGE),'Мост дополнительной ВМ уже существует')
        _submit(_network_xml(profile),'net-create')
        if acquired:
            acquired()
    else:
        require(acquired is None,'Временная сеть уже создана другим запуском')
    check_link(profile)


def _ports(profile,nics):
    """Include both managed libvirt ports and any foreign kernel bridge member."""
    p = profiles.for_profile(profile)
    expected = {nic.find('target').get('dev') for nic in nics}
    bridge = SYS_NET/p.BRIDGE/'brif'
    ports = virsh('net-port-list',network_id(profile['uuid'],p),'--uuid').splitlines()
    require(len(expected)==len(nics)==len(ports)==len(set(ports))
            and all(nic.find('source').get('portid') in ports for nic in nics)
            and {entry.name for entry in bridge.iterdir()}==expected,
            'Мост дополнительной ВМ используется посторонним интерфейсом или изменились порты')


def remove_link(profile):
    uid = network_id(profile['uuid'],profiles.for_profile(profile))
    if not linked(profile):
        return
    root = check_link(profile)
    require(root.get('connections','0')=='0','Мост дополнительной ВМ используется')
    _ports(profile,[])
    virsh('net-destroy',uid)
    require(not linked(profile),'Временная сеть дополнительной ВМ осталась активна')


def _interface(profile, side):
    p = profiles.for_profile(profile)
    uid = profile['uuid']
    nic = ET.Element('interface',type='network')
    ET.SubElement(nic,'mac',address=profiles.mac(uid,side))
    ET.SubElement(nic,'source',network=LAN if side=='lan' else p.LINK)
    ET.SubElement(nic,'model',type='virtio')
    if side=='alpine':
        ET.SubElement(nic,'alias',name=p.ALIAS)
    else:
        ET.SubElement(nic,'filterref',filter=filters.name(uid,side))
    return nic


def _check_nic(nic, profile, side):
    expected = _interface(profile,side)
    source = nic.find('source')
    bridge = BRIDGES[expected.find('source').get('network')]
    target = nic.find('target')
    require(nic.attrib==expected.attrib and source is not None
            and set(source.attrib)<={'network','bridge','portid'} and source.get('bridge')==bridge
            and target is not None and re.fullmatch(r'vnet[0-9]+',target.get('dev',''))
            and all(child.tag in ('source','mac','target','model','alias','address','filterref','link')
                    and len(nic.findall(child.tag))==1 and not len(child) for child in nic)
            and all(nic.find(n.tag) is not None and (n.attrib==nic.find(n.tag).attrib
                    if n.tag!='source' else n.get('network')==source.get('network')) for n in expected)
            and (nic.find('filterref') is None)==(side=='alpine')
            and (nic.find('link') is None or nic.find('link').get('state')=='up'),
            'Не совпадает активный интерфейс шлюза: '+side)


def alpine_peers(root, *, selected=None):
    """Match every live-only NIC by its registered link and unique alias, in any order."""
    nics = root.findall('devices/interface')
    require(root.tag=='domain' and root.findtext('name')=='sys-net'
            and 1<=len(nics)<=1+len(profiles.NODES)
            and nics[0].get('type')=='network' and nics[0].find('source[@network="netvm-wan"]') is not None
            and nics[0].find('model[@type="virtio"]') is not None,
            'Неожиданная конфигурация интерфейсов sys-net')
    peers = {}
    links = {item.LINK:item for item in profiles.NODES.values()}
    for nic in nics[1:]:
        source = nic.find('source')
        link = source.get('network') if source is not None else None
        require(link in links and link not in peers,'Неизвестный или повторный интерфейс Alpine')
        item = links[link]
        if selected and item is profiles.for_profile(selected[0]):
            profile,binding = selected
        else:
            profile = item.load()
            binding = item.binding(profile)
        require(root.findtext('uuid')==binding['net_uuid'] and
                binding.get('wan_peer',item.mac(profile['uuid'],'alpine'))==item.mac(profile['uuid'],'alpine'),
                'Сменился UUID или MAC Alpine')
        _check_nic(nic,profile,'alpine')
        peers[link] = (profile,binding,nic)
    for link,item in links.items():
        require(len(root.findall(f'devices/*/alias[@name="{item.ALIAS}"]'))==int(link in peers),
                'Посторонний или повторный alias дополнительной карты Alpine')
    if peers:
        for tag,attr in [('target','dev'),('mac','address')]:
            values = {item.get(attr) for nic in nics for item in nic.findall(tag)}
            require(len(values)==len(nics) and None not in values,'Повтор TAP или MAC в sys-net')
    return peers


def alpine_nic(root, profile, binding):
    require(root.findtext('uuid')==binding['net_uuid'],'Изменился UUID sys-net')
    peers = alpine_peers(root,selected=(profile,binding))
    record = peers.get(profiles.for_profile(profile).LINK)
    return record[2] if record else None


def _alpine(profile, net_uuid):
    binding = {'net_uuid':net_uuid}
    require(virsh('domuuid','sys-net')==net_uuid and net_uuid in virsh('list','--all','--persistent','--uuid').splitlines(),
            'Изменился UUID или тип регистрации sys-net')
    saved = virsh('dumpxml',net_uuid,'--inactive')
    require(len(ET.fromstring(saved).findall('devices/interface'))==1
            and alpine_nic(ET.fromstring(saved),profile,binding) is None,
            'Дополнительная карта sys-net не должна присутствовать в постоянной конфигурации')
    if net_uuid in virsh('list','--inactive','--uuid').splitlines():
        return saved,False,None,()
    require(net_uuid in virsh('list','--state-running','--uuid').splitlines(),'sys-net не работает')
    live = ET.fromstring(virsh('dumpxml',net_uuid))
    nic = alpine_nic(live,profile,binding)
    neighbors = tuple(sorted(ET.canonicalize(ET.tostring(other,encoding='unicode'),strip_text=True)
                             for other in live.findall('devices/interface') if other is not nic))
    return saved,True,nic,neighbors


def attached(profile, net_uuid):
    return _alpine(profile,net_uuid)[2] is not None


def attach(profile, net_uuid, *, acquired=None):
    check_link(profile)
    saved,running,nic,neighbors = _alpine(profile,net_uuid)
    require(running,'Нужна работающая sys-net')
    require(nic is None or acquired is None,'Дополнительная карта Alpine уже подключена другим запуском')
    if nic is None:
        require(not present(profile),'Не подключаю карту при работающей дополнительной ВМ')
        _ports(profile,[])
        _submit(ET.tostring(_interface(profile,'alpine'),encoding='unicode'),
                'attach-device',net_uuid,flag='--live')
        if acquired:
            acquired()
        current,running,nic,after = _alpine(profile,net_uuid)
        require(after==neighbors,'Изменились соседние интерфейсы sys-net')
        require(current==saved and running and nic is not None,'Не подтверждено подключение дополнительной карты sys-net')
        _ports(profile,[nic])
    return nic


def _wait(done, seconds, message):
    deadline = time.monotonic()+seconds
    while not done():
        require(time.monotonic()<deadline,message)
        time.sleep(1)


def detach(profile, net_uuid):
    p = profiles.for_profile(profile)
    require(not present(profile),'Сначала остановите дополнительную ВМ')
    saved,_,nic,neighbors = _alpine(profile,net_uuid)
    if nic is None:
        return
    check_link(profile)
    virsh('detach-device-alias',net_uuid,p.ALIAS,'--live')
    def removed():
        current,_,remaining,after = _alpine(profile,net_uuid)
        require(after==neighbors,'Изменились соседние интерфейсы sys-net')
        require(current==saved,'Изменилась постоянная конфигурация sys-net')
        return remaining is None
    _wait(removed,30,'Не подтверждено отключение дополнительной карты sys-net')


def _guest_xml(profile):
    p = profiles.for_profile(profile)
    root = ET.fromstring(f"""<domain type="kvm">
  <name>{p.NAME}</name><uuid>{UUID(profile['uuid'])}</uuid>
  <memory unit="MiB">1024</memory><vcpu>1</vcpu>
  <os><type arch="x86_64" machine="q35">hvm</type><boot dev="hd"/></os>
  <features><acpi/><apic/></features><cpu mode="host-passthrough"/>
  <pm>
    <suspend-to-mem enabled="no"/>
    <suspend-to-disk enabled="no"/>
  </pm>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/><source/><target dev="vda" bus="virtio"/>
    </disk>
    <serial type="pty"><target port="0"/></serial>
    <console type="pty"><target type="serial" port="0"/></console>
    <rng model="virtio"><backend model="random">/dev/urandom</backend></rng>
  </devices>
</domain>""")
    root.find('devices/disk/source').set('file',str(p.DISK))
    for side in ('lan','wan'):
        root.find('devices').append(_interface(profile,side))
    return ET.tostring(root,encoding='unicode')


def guest(root, profile, binding, *, stopping=False):
    """Validate live domain XML without performing any external calls."""
    from topology import check_guest_power
    if not stopping:
        check_guest_power(root)
    p = profiles.for_profile(profile)
    uid = profile['uuid']
    require(root.tag=='domain' and root.get('type')=='kvm' and root.findtext('name')==p.NAME
            and root.findtext('uuid')==uid and uid not in (binding['net_uuid'],binding['primary_uuid'])
            and binding['wan_peer']==profiles.mac(uid,'alpine')
            and len(root.findall('os'))==1 and root.find('os/type[@arch="x86_64"]') is not None
            and root.findtext('os/type')=='hvm' and root.find('os/boot[@dev="hd"]') is not None
            and all(n.tag in ('type','boot') for n in root.find('os'))
            and not any(n.tag.startswith('{') for n in root)
            and len(root.findall('devices'))==1
            and all(n.tag in ('emulator','controller','disk','interface','input','memballoon','watchdog',
                              'serial','console','rng','audio') for n in root.find('devices'))
            and all(n.get('type')=='pty' for tag in ('serial','console') for n in root.findall('devices/'+tag))
            and len(root.findall('devices/rng'))==1
            and root.findtext('devices/rng/backend[@model="random"]')=='/dev/urandom',
            'Неожиданная конфигурация дополнительной ВМ')
    drives = root.findall('devices/disk')
    require(len(drives)==1 and drives[0].get('type')=='file' and drives[0].get('device')=='disk'
            and len(drives[0].findall('source'))==1 and drives[0].find('source').get('file')==str(p.DISK)
            and drives[0].find('driver[@name="qemu"][@type="qcow2"]') is not None
            and drives[0].find('target[@dev="vda"][@bus="virtio"]') is not None
            and all(drives[0].find(tag) is None for tag in ('readonly','shareable','backingStore/source',
                                                           'dataStore','source/dataStore','source/encryption')),
            'Неожиданный диск дополнительной ВМ')
    nics = root.findall('devices/interface')
    require(len(nics)==2,'Нужны две карты дополнительной ВМ')
    for nic,side in zip(nics,('lan','wan')):
        _check_nic(nic,profile,side)
    require(nics[0].find('target').get('dev')!=nics[1].find('target').get('dev'),'Повтор TAP дополнительной ВМ')
    return nics


def _filters(profile,binding):
    p = profiles.for_profile(profile)
    uid = profile['uuid']
    require(binding['wan_peer']==profiles.mac(uid,'alpine'),'Изменился MAC дополнительной карты Alpine')
    return [(filters.name(uid,side),filters.specification(uid,side,address,profiles.mac(uid,side),
                                                        peer,binding[side+'_peer']))
            for side,address,peer in [('lan',profile['ip'],'10.137.0.2'),('wan',p.WAN,p.GATEWAY)]]


def _ensure_filters(profile,binding):
    pending = []
    for label,xml in _filters(profile,binding):
        # nwfilter-define replaces existing rules. Never invoke it on a collision.
        rows = virsh('nwfilter-list').splitlines()
        require(len(rows)>=2 and set(rows[1].strip())=={'-'},'Неизвестный формат nwfilter-list')
        expected = ET.fromstring(xml).findtext('uuid')
        existing = False
        for line in rows[2:]:
            identity,found = line.split(maxsplit=1)
            if str(UUID(identity))==expected or found==label:
                require(identity==expected and found==label and not existing,'Конфликт имён фильтров шлюза')
                filters.verify(virsh('nwfilter-dumpxml',label),xml)
                existing = True
        if not existing:
            pending.append((label,xml))
    for label,xml in pending:
        _submit(xml,'nwfilter-define')
        filters.verify(virsh('nwfilter-dumpxml',label),xml)


def _live(profile,binding, *, stopping=False):
    uid = profile['uuid']
    require(present(profile) and uid in virsh('list','--state-running','--uuid').splitlines(),
            'Не подтверждена работа временной дополнительной ВМ')
    return guest(ET.fromstring(virsh('dumpxml',uid)),profile,binding,stopping=stopping)


def verify_filters(profile,binding):
    p = profiles.for_profile(profile)
    nics = _live(profile,binding)
    for nic,(label,xml) in zip(nics,_filters(profile,binding)):
        filters.verify(virsh('nwfilter-dumpxml',label),xml)
        tap = nic.find('target').get('dev')
        active = ET.fromstring(virsh('nwfilter-binding-dumpxml',tap))
        mac = nic.find('mac').get('address')
        require(active.tag=='filterbinding'
                and all(len(active.findall(tag))==1 for tag in ('owner','portdev','mac','filterref'))
                and all(n.get('name')==nic.find('source').get('bridge') for n in active.findall('linkdev'))
                and active.findtext('owner/uuid')==profile['uuid']
                and active.findtext('owner/name')==p.NAME and active.find('portdev[@name="%s"]' % tap) is not None
                and active.find('mac[@address="%s"]' % mac) is not None
                and active.find('filterref').get('filter')==label
                and all(param.tag=='parameter' and param.attrib==dict(name='MAC',value=mac)
                        for param in active.find('filterref')),
                'Не подтверждена привязка фильтра шлюза к '+tap)
    return nics


def create(profile,binding, *, acquired=None):
    from topology import network as check_network
    check_link(profile)
    check_network(virsh('net-dumpxml',LAN),LAN)
    alpine = _alpine(profile,binding['net_uuid'])[2]
    require(alpine is not None,'Не подключена дополнительная карта Alpine')
    if not present(profile):
        _ports(profile,[alpine])
        _ensure_filters(profile,binding)
        require(not present(profile),'Во время подготовки появилась дополнительная ВМ')
        _submit(_guest_xml(profile),'create')
        if acquired:
            acquired()
    else:
        require(acquired is None,'Дополнительная ВМ уже создана другим запуском')
    lan,wan = verify_filters(profile,binding)
    _ports(profile,[alpine,wan])
    return lan.find('target').get('dev')


def shutdown(profile):
    p = profiles.for_profile(profile)
    uid = profile['uuid']
    if not present(profile):
        return
    # A power policy violation must not prevent a verified ACPI shutdown.
    _live(profile,p.binding(profile),stopping=True)
    virsh('shutdown',uid,'--mode','acpi')
    _wait(lambda:uid not in virsh('list','--all','--uuid').splitlines(),90,
          'Не подтверждено штатное выключение дополнительной ВМ. Принудительной остановки нет.')
    require(not present(profile),'На месте дополнительной ВМ появилась другая ВМ')
