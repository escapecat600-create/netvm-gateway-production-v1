"""Cross-check a frozen deployment snapshot. Never consult libvirt or live registrations."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from uuid import UUID
from xml.etree import ElementTree as ET

import yaml

import endpoint
import firewall_os
import gateway_nodes as nodes
import locations
import parallel_profile as gateways
import profiles
from pci_audit import require
from rehearsal_sources import BUILD, _pin, _stamp
import sys_net_disk as uplink
import topology

SHA = r'[0-9a-f]{64}'
BINDING = {'receipt','inode','primary_uuid','net_uuid','lan_peer','wan_peer'}
ROUTER = {'config','sha256','uuid','phase','wifi_control','file','temporary',
          uplink.WIFI_SHA,*uplink.PARALLEL_KEYS}
SAVED = {'primary/base.qcow2','primary/disk.qcow2','primary/seed.iso',
         'uplink/selected','uplink/stage/sys-net.qcow2','uplink/stage/checksums',
         'before-pci/profiles.json','before-pci/routes.json',
         *(f'before-pci/{name}.xml' for name in (nodes.PRIMARY,nodes.UPLINK)),
         *(f'{role}/{file}' for role in nodes.ALIASES
           for file in ('profile.json','configured.json','disk.json','image/base.qcow2','image/receipt.json'))}
PROTECTED = {'terraform.tfstate','uplink.json','uplink.qcow2',*(r+'.qcow2' for r in nodes.ALIASES)}


def _json(raw):
    obj = json.loads(raw,object_pairs_hook=firewall_os._unique)
    require(isinstance(obj,dict),'Нужна запись JSON')
    return obj


def _read(path, stamps, row=None, *, links=1):
    st = _pin(path,stamps,links=(links,))
    small = path.suffix not in ('.iso','.qcow2')
    require(stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=(1<<20 if small else 10<<30),
            'Проверьте размер и режим сохранённого файла')
    if row is not None:
        require(type(row['size']) is int and st.st_size==row['size'] and re.fullmatch(SHA,row['sha256']),
                'Не подтверждён размер архивной копии')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        require(os.path.samestat(st,os.fstat(stream.fileno())),'Подмена файла')
        if small:
            data = stream.read(st.st_size+1)
            digest = hashlib.sha256(data).hexdigest()
        else:
            data = None
            digest = hashlib.file_digest(stream,'sha256').hexdigest()
    _pin(path,stamps,links=(links,))
    require(row is None or digest==row['sha256'],'Не совпадает SHA-256 архивной копии')
    return data


def _bundle(snapshot, stamps):
    require(os.geteuid()!=0 and snapshot.parent==BUILD and re.fullmatch(r'offline-[\w-]+',snapshot.name),
            'Ожидался закрытый снимок offline-*')
    _pin(BUILD,stamps,directory=True)
    _pin(snapshot,stamps,directory=True)
    local = _json(_read(snapshot/'local.json',stamps))
    hardware, = local.keys()-SAVED
    require(SAVED<=local.keys() and re.fullmatch('hardware/'+SHA+r'\.json',hardware),
            'Не совпадает состав локального снимка')
    # copy.py publishes a hard link to its private manifest. No other hard links are valid.
    protected = _json(_read(snapshot/'protected.json',stamps,links=2))
    require(protected.keys()=={'directory','files'} and protected['files'].keys()==PROTECTED
            and re.fullmatch(r'private-[a-zA-Z0-9_-]+',protected['directory']),
            'Не совпадает состав защищённого снимка')
    private = snapshot/protected['directory']
    _pin(private,stamps,directory=True)
    _pin(private/'manifest.json',stamps,links=(2,))
    require(set(snapshot.glob('private-*'))=={private}
            and (private/'manifest.json').samefile(snapshot/'protected.json'),'Подмена манифеста')
    data = {}
    for folder,files in ((private,protected['files']),(snapshot/'saved',local)):
        # Descend only through verified directories and reject unlisted transaction files.
        expected = set(files)
        if folder==private:
            expected.update(('manifest.json','copy.log'))
            _pin(private/'copy.log',stamps)
        paths = {folder/k for k in expected}
        dirs = {folder/p for name in expected for p in Path(name).parents}
        for directory in sorted(dirs):
            st = _pin(directory,stamps,directory=True)
            require(stat.S_IMODE(st.st_mode)==0o700 and
                    set(directory.iterdir())=={p for p in dirs|paths if p.parent==directory},
                    'Лишняя, незавершённая или отсутствующая запись')
        for name,row in files.items():
            if folder==private:
                require(row.keys()=={'size','sha256'},'Схема защищённой копии')
            else:
                mark = row['stamp']
                require(row.keys()=={'size','sha256','stamp'} and len(mark)==5 and mark[2]==row['size']
                        and all(type(i) is int and i>=0 for i in mark),'Схема локальной копии')
            data[name] = _read(folder/name,stamps,row)
    return data,local,hardware


def _uuid(value):
    return str(UUID(value))==value


def _mac(value):
    return (re.fullmatch(r'(?:[a-f0-9]{2}:){5}[a-f0-9]{2}',value)
            and not int(value[:2],16)&1 and int(value.replace(':',''),16)!=0)


def _router(data, local, hardware):
    reg = _json(data['uplink.json'])
    hw = _json(data[hardware])
    require(hw==_json(data['before-pci/profiles.json']) and set(hw)=={'version','machine','profiles','active'}
            and hw['version']==1 and type(hw['version']) is int and hardware=='hardware/'+hw['machine']+'.json'
            and hw['profiles'][hw['active']]==reg['config'],'Аппаратный профиль не совпал')
    for name,profile in hw['profiles'].items():
        profiles.validate_name(name)
        profiles.validate_profile(profile)
    # "temporary" is retained by the original publisher even after a successful first boot.
    require(reg.keys()==ROUTER and reg['phase']=='started' and reg['wifi_control']==uplink.WIFI_CONTROL
            and re.fullmatch(r'\.netvm-[\w-]{8}',reg['temporary']) and re.fullmatch(SHA,reg[uplink.WIFI_SHA])
            and uplink._changes_valid({},{k:reg[k] for k in uplink.PARALLEL_KEYS})
            and isinstance(reg['file'],list) and len(reg['file'])==2 and all(type(i) is int and i>0 for i in reg['file']),
            'Отсутствует завершённая регистрация uplink')
    checks = data['uplink/stage/checksums'].decode('ascii').splitlines()
    names = ('sys-net.qcow2','inputs','base.sha512','adapter.alias','adapter.info')
    require(all(re.fullmatch(SHA+'  '+re.escape(name),line) for name,line in zip(names,checks,strict=True))
            and reg['sha256']==local['uplink/stage/sys-net.qcow2']['sha256']==checks[0][:64]
            and data['uplink/selected']==(checks[1][:64]+'\n').encode(),'Не совпадает исходная сборка uplink')
    return reg


def _domains(data,reg):
    ids,macs = {},[]
    for name in (nodes.PRIMARY,nodes.UPLINK):
        raw = data['before-pci/'+name+'.xml']
        require(b'<!' not in raw,'Неожиданное определение XML')
        topology.domain(raw,name,reg['config']['USB_PCI_BDF'])
        xml = ET.fromstring(raw)
        uid, = xml.findall('uuid')
        ids[name] = uid.text
        require(_uuid(uid.text) and len(xml.findall('name'))==1,'Некорректный UUID в XML')
        for nic in xml.findall('devices/interface'):
            mac, = nic.findall('mac')
            require(len(nic.findall('source'))==1 and _mac(mac.get('address')),'Неверный интерфейс')
            macs.append(mac.get('address'))
        if name==nodes.PRIMARY:
            disk,cd = xml.findall('devices/disk')
            source, = disk.findall('source')
            seed, = cd.findall('source')
            require(disk.get('device')=='disk' and disk.get('type')=='volume'
                    and source.attrib==dict(pool='default',volume=locations.FREEBSD_DISK.name)
                    and disk.find('driver').get('type')=='qcow2' and cd.get('device')=='cdrom'
                    and seed.attrib==dict(file=str(locations.FREEBSD_SEED)),'Не совпадают диски primary')
    require(len(set(ids.values()))==2 and reg['uuid']==ids[nodes.UPLINK] and len(set(macs))==3,
            'Не совпадают UUID или MAC основной пары')
    return ids,macs


def _state(raw, uid, macs):
    # The archived state can predate the separate autostart migration. Verify identity,
    # storage and configuration, never infer current power or autostart from state.
    state = _json(raw)
    require(state['version']==4 and not state['outputs'] and state['check_results']
            and all(c['status']=='pass' and all(o['status']=='pass' for o in c['objects'])
                    for c in state['check_results']),'Незавершённый state')
    specs = {'libvirt_domain':'freebsd_node','libvirt_volume':'freebsd_disk',
             'libvirt_cloudinit_disk':'freebsd_seed','libvirt_network':'netvm_wan','local_file':'ansible_inventory'}
    result = {}
    for resource in state['resources']:
        kind = resource['type']
        item, = resource['instances']
        index = nodes.PRIMARY if kind in ('libvirt_domain','libvirt_volume','libvirt_cloudinit_disk') else None
        require(kind not in result and resource['name']==specs[kind] and resource['mode']=='managed'
                and 'module' not in resource and item.get('index_key')==index
                and not {'deposed','status'}.intersection(item),'Неверный ресурс state')
        result[kind] = item['attributes']
    dom,vol,seed,wan,inventory = (result[k] for k in specs)
    disk, = dom['disk']
    require(dom['id']==uid and dom['name']==nodes.PRIMARY and vol['name']==locations.FREEBSD_DISK.name
            and disk['volume_id']==vol['id']==str(locations.FREEBSD_DISK) and vol['format']=='qcow2'
            and vol['base_volume_id']==str(locations.FREEBSD_BASE) and vol['pool']==seed['pool']=='default'
            and vol['size']==8<<30 and dom['cloudinit']==seed['id'] and seed['name']==locations.FREEBSD_SEED.name
            and seed['id'].startswith(str(locations.FREEBSD_SEED)+';') and _uuid(seed['id'].split(';',1)[1])
            and yaml.safe_load(seed['meta_data'])=={'instance-id':nodes.PRIMARY+'-01','local-hostname':nodes.PRIMARY},
            'Не совпадают primary и state')
    lan,peer = dom['network_interface']
    require([lan['mac'].lower(),peer['mac'].lower()]==macs[:2]
            and lan['network_name']==topology.LAN and peer['network_name']==wan['name']==topology.WAN
            and _uuid(lan['network_id']) and _uuid(wan['id']) and lan['network_id']!=wan['id']==peer['network_id']
            and wan['bridge']=='virbr-netwan' and wan['mode']=='none' and not wan['dhcp'],
            'Не совпадают сети primary')
    content = inventory['content']
    require(hashlib.sha256(content.encode()).hexdigest()==inventory['content_sha256'],'Повреждён inventory')
    hosts = yaml.safe_load(content)['all']['hosts']
    host = hosts[nodes.PRIMARY]
    primary = endpoint.validated(host['lan_ip'],host['socks_port'])
    require(set(hosts)=={nodes.PRIMARY} and host['ansible_host']==primary.ip and host['allow_direct_dns'] is False
            and host['wan_ip']=='10.137.1.2' and host['upstream_gw']=='10.137.1.1'
            and yaml.safe_load(seed['network_config'])==dict(version=2,ethernets={
                'vtnet0':{'addresses':[primary.ip+'/24']},
                'vtnet1':{'addresses':[host['wan_ip']+'/24'],'gateway4':host['upstream_gw']}}),
            'Не совпадают сетевые настройки seed')
    user, = [u for u in yaml.safe_load(seed['user_data'])['users'] if isinstance(u,dict) and u.get('name')=='root']
    admin, = user['ssh_authorized_keys']
    return primary,firewall_os.public_key(admin)


def _records(data,local,hardware):
    reg = _router(data,local,hardware)
    ids,macs = _domains(data,reg)
    primary,admin = _state(data['terraform.tfstate'],ids[nodes.PRIMARY],macs)
    result = {'primary':{},'uplink':{'uplink.json':reg}}
    profiles_seen,keys,lan = [],{admin},set()
    inodes = {str(reg['file'][1])}
    require(set(reg[uplink.PARALLEL_PEERS])==set(nodes.ALIASES.values()),'Неполный набор привязок')
    for node in nodes.ADDITIONAL:
        folder = node.role+'/'
        driver = gateways.Gateway(node)
        profile = driver.check(_json(data[folder+'profile.json']),primary)
        driver._distinct(profile,profiles_seen)
        profiles_seen.append(profile)
        uid = profile['uuid']
        receipt = _json(data[folder+'image/receipt.json'])
        key = receipt['host_key']
        require(profile['admin']==admin and uid not in ids.values()
                and receipt.keys()=={'profile','wan','host_key','sha256'} and receipt['profile']==profile
                and type(receipt['profile']['version']) is int and receipt['wan']==node.address
                and key==firewall_os.public_key(key) and key not in keys
                and receipt['sha256']==local[folder+'image/base.qcow2']['sha256'],
                'Не совпадает профиль шлюза и образ')
        keys.add(key)
        disk = _json(data[folder+'disk.json'])
        configured = _json(data[folder+'configured.json'])
        require(disk==configured and disk.keys()==BINDING and re.fullmatch('[1-9][0-9]*',disk['inode'])
                and disk['inode'] not in inodes and disk['receipt']==local[folder+'image/receipt.json']['sha256']
                and disk['primary_uuid']==ids[nodes.PRIMARY] and disk['net_uuid']==ids[nodes.UPLINK]
                and _mac(disk['lan_peer']) and disk['wan_peer']==gateways.mac(uid,'alpine')
                and reg[uplink.PARALLEL_PEERS][node.name]==dict(mac=disk['wan_peer'],token=profile['token']),
                'Не совпадают диск, настройка и привязка шлюза')
        inodes.add(disk['inode'])
        macs.extend(gateways.addresses(uid))
        lan.add(disk['lan_peer'])
        result[node.role] = {'disk.json':disk,'configured.json':configured}
    require(len(lan)==1 and not lan.intersection(macs) and len(set(macs))==len(macs),'Конфликт MAC')
    return result


def load(snapshot: Path) -> dict[str,dict[str,dict]]:
    stamps = {}
    try:
        bundle = _bundle(snapshot.absolute(),stamps)
        result = _records(*bundle)
        require(all(_stamp(path,path.lstat())==identity for path,identity in stamps.items()),
                'Во время проверки изменился комплект регистраций')
        return result
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError,ET.ParseError,yaml.YAMLError):
        # Parser errors can contain private state, key material or guest addresses.
        raise ValueError('Не подтверждены сохранённые регистрации или связи снимка') from None


def bind(role: str, records: dict[str,dict], path: Path) -> dict[str,dict]:
    """Substitute only local file identities. Never modify the caller's registrations."""
    path = path.absolute()
    st = _pin(path,{})
    require(stat.S_IMODE(st.st_mode)==0o600 and st.st_size>0,'Нужен закрытый расходный диск')
    copy = deepcopy(records)
    if role=='primary':
        require(copy=={},'Лишняя регистрация primary')
    elif role=='uplink':
        require(copy.keys()=={'uplink.json'} and copy['uplink.json'].keys()==ROUTER
                and copy['uplink.json']['phase']=='started','Некорректная запись uplink')
        copy['uplink.json']['file'] = [st.st_dev,st.st_ino]
    else:
        require(role in nodes.ALIASES and copy.keys()=={'disk.json','configured.json'}
                and copy['disk.json'].keys()==BINDING and copy['disk.json']==copy['configured.json'],
                'Некорректные записи шлюза')
        for row in copy.values():
            row['inode'] = str(st.st_ino)
    return copy
