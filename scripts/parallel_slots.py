"""Plan missing virtual PCIe hotplug ports for the powered-off Alpine guest."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import qcow_recovery
from pci_audit import require


def free_ports(root):
    require(root.find("devices/controller[@model='pcie-root']") is not None
            and root.find('os/type') is not None and 'q35' in root.find('os/type').get('machine',''),
            'Автоматическое расширение виртуальных портов поддерживается только для sys-net Q35')
    ports = {int(c.get('index')) for c in root.findall('devices/controller[@model="pcie-root-port"]')
             if c.find('target[@hotplug="off"]') is None}
    occupied = {int(a.get('bus'),0) for a in root.findall('devices/*/address[@type="pci"]')}
    return ports-occupied


def plan(xml, count):
    tree = ET.fromstring(xml)
    require(tree.findtext('name')=='sys-net' and len(tree.findall('devices/interface'))==1
            and tree.find('devices/interface/source[@network="netvm-wan"]') is not None,
            'Неожиданная постоянная схема sys-net')
    missing = count-len(free_ports(tree))
    if missing<=0:
        return None
    devices = tree.find('devices')
    indices = sorted(int(c.get('index')) for c in devices.findall('controller[@type="pci"]'))
    require(indices==list(range(len(indices))) and len(indices)+missing<=256,
            'Неоднозначная нумерация виртуальных контроллеров sys-net')
    for index in range(len(indices),len(indices)+missing):
        ET.SubElement(devices,'controller',type='pci',model='pcie-root-port',index=str(index))
    return ET.tostring(tree,encoding='unicode')


def _ports_only(before, after, count):
    previous,current = ET.fromstring(before),ET.fromstring(after)
    required = count-len(free_ports(previous))
    start = len(previous.findall('devices/controller[@type="pci"]'))
    devices = current.find('devices')
    for index in range(start,start+required):
        node = devices.find(f'controller[@model="pcie-root-port"][@index="{index}"]')
        require(node is not None and node.get('type')=='pci' and
                all(n.tag in ('model','target','alias','address') for n in node),
                'Неожиданный тип добавленного контроллера')
        devices.remove(node)
    def canonical(root):
        return ET.canonicalize(ET.tostring(root,encoding='unicode'),strip_text=True)
    require(canonical(previous)==canonical(current),'Изменились другие устройства или настройки sys-net')


def check_change(before, after, count):
    _ports_only(before,after,count)
    require(len(free_ports(ET.fromstring(after)))==count,
            'Не подтверждено добавление виртуальных портов sys-net')


def _save(path,xml):
    with path.open('x') as out:
        os.fchmod(out.fileno(),0o600)
        out.write(xml)
        out.flush()
        os.fsync(out.fileno())
    handle = os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def _offline(uid,xml):
    qcow_recovery.offline('sys-net',uid,hashlib.sha256(xml.encode()).hexdigest())


def prepare(xml,uid,count,state):
    """Save and validate the rollback XML and proposal before changing the disk."""
    proposal = plan(xml,count)
    if not proposal:
        return
    _offline(uid,xml)
    backup = Path(tempfile.mkdtemp(prefix='before-ports-',dir=state))
    old,new = backup/'sys-net.xml',backup/'proposed.xml'
    _save(old,xml)
    _save(new,proposal)
    qcow_recovery.sync_dir(state)
    print('[INFO] Копия XML выключенной Alpine',old,flush=True)
    for path in (old,new):
        subprocess.run(['virt-xml-validate',str(path),'domain'],check=True,timeout=30)
    return backup


def _check_file(path,expected):
    stamp = qcow_recovery.stamp(path)
    require(stamp[2]==len(expected.encode()) and path.read_bytes()==expected.encode()
            and qcow_recovery.stamp(path)==stamp, f'Изменился проверенный XML {path}')


def reserve(xml,uid,count,state,virsh,*,backup=None):
    """Recheck the validated files and inactive domain after disk publication."""
    if backup is None:
        backup = prepare(xml,uid,count,state)
        if backup is None:
            return
    proposal = plan(xml,count)
    require(proposal and backup.parent==state,'Неверный план добавления портов sys-net')
    old,new = backup/'sys-net.xml',backup/'proposed.xml'
    _offline(uid,xml)
    _check_file(old,xml)
    _check_file(new,proposal)
    changed = None
    try:
        virsh('define','--validate',str(new))
        changed = virsh('dumpxml',uid,'--inactive')
        _offline(uid,changed)
        check_change(xml,changed,count)
    except BaseException as error:
        # A failed define or foreign change cannot be attributed to this run.
        # Never replace someone else's edit with the old snapshot.
        try:
            actual = virsh('dumpxml',uid,'--inactive')
            if actual!=xml:
                require(changed is not None and actual==changed,'XML изменился параллельно с подготовкой')
                _ports_only(xml,changed,count)
                _offline(uid,changed)
                _check_file(old,xml)
                virsh('define','--validate',str(old))
                _offline(uid,xml)
        except Exception as rollback:
            raise ValueError(f'Проверьте восстановление XML sys-net из {old}. Ошибка {rollback}') from error
        raise
    print('[OK] Свободных виртуальных PCIe-портов в sys-net',len(free_ports(ET.fromstring(changed))))
