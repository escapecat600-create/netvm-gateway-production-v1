"""Publish only the verified disk and resume only our own interrupted definition."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET

import sys_net_disk as disk
from pci_audit import check, require, BDF
from state_file import write_json
from topology import domain, virsh, check_autostart, network, WAN


def xml_for(bdf, identity):
    require(re.fullmatch(BDF,bdf), 'Invalid PCI address')
    return Path(__file__).with_name('sys_net.xml.in').read_text().format(
        disk_path=disk.DISK, segment=bdf[:4], bus=bdf[5:7], slot=bdf[8:10], function=bdf[11], identity=uuid.UUID(identity))


def present():
    return 'sys-net' in virsh('list','--all','--name').splitlines()


def validate_existing(record, bdf):
    xml = virsh('dumpxml','sys-net','--inactive')
    domain(xml,'sys-net',bdf)
    require(ET.fromstring(xml).findtext('uuid') == record['uuid'], 'Foreign sys-net UUID')
    require(virsh('domstate','sys-net') == 'shut off', 'sys-net must be shut off')
    for flag in ('--autostart','--with-managed-save'):
        require('sys-net' not in virsh('list','--all',flag,'--name').splitlines(), flag)


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stat(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _private(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
            and st.st_nlink == 1 and not st.st_mode & 0o077)


def _finish_copy(marker, record):
    # Under disk.locked(). Never discover temporary images by glob or by age.
    st = _stat(marker)
    if st is None:
        return
    require(_private(st) and st.st_size <= 1024, 'Unsafe sys-net copy marker')
    note = json.loads(marker.read_text())
    require(isinstance(note, dict) and set(note) == {'temporary','file'}
            and isinstance(note['temporary'], str)
            and re.fullmatch(r'\.netvm-copy-[a-z0-9_]+',note['temporary'])
            and isinstance(note['file'], list) and len(note['file']) == 2
            and all(type(n) is int for n in note['file']), 'Invalid sys-net copy marker')
    if _stat(disk.RECORD):
        require(note == {k:record.get(k) for k in note}, 'Copy marker differs from receipt')
    else:
        path = disk.DISK.parent/note['temporary']
        require('file' not in record and not _stat(disk.DISK) and path.parent.stat().st_dev == note['file'][0],
                'Unexpected disk or filesystem during interrupted copy')
        pending = _stat(path)
        if pending:
            require(_private(pending) and disk.identity(path)==note['file'],
                    'Interrupted temporary disk changed')
            path.unlink()
        _sync_directory(path.parent)
    require(os.path.samestat(st,marker.lstat()), 'Copy marker changed')
    marker.unlink()
    _sync_directory(marker.parent)


def publish(source, record):
    target = disk.DISK
    marker = disk.STATE/'sys-net-copy.json'
    _finish_copy(marker,record)
    if 'file' not in record:
        require(not os.path.lexists(target), 'Existing disk without matching receipt')
        with tempfile.NamedTemporaryFile(dir=target.parent,prefix='.netvm-copy-',delete=False) as tmp:
            path = Path(tmp.name)
            try:
                st = os.fstat(tmp.fileno())
                note = dict(temporary=path.name,file=[st.st_dev,st.st_ino])
                write_json(marker,note)
                _sync_directory(disk.STATE.parent)  # locked() may have just created STATE.
                with source.open('rb') as src:
                    shutil.copyfileobj(src,tmp)
                tmp.flush()
                os.fsync(tmp.fileno())
                require(disk.digest(path)==record['sha256'],'Disk checksum mismatch')
                disk.inspect(path, record['wifi_helper_sha256'])
                st = os.fstat(tmp.fileno())
                require(_private(st) and disk.identity(path) == note['file'],
                        'Temporary disk changed')
                # The receipt may be on another filesystem. Persist its referent first.
                _sync_directory(target.parent)
                record.update(note)
                disk.save(record)
            except BaseException:
                # A failed receipt fsync can follow a successful rename.
                pending = _stat(path)
                if (not _stat(disk.RECORD) and not _stat(target) and pending
                        and _private(pending) and os.path.samestat(pending,os.fstat(tmp.fileno()))):
                    path.unlink()
                raise
        _finish_copy(marker,record)
    path = target.parent/record['temporary']
    require(path.parent==target.parent and path.name.startswith('.netvm-'), 'Invalid temporary disk')
    if not os.path.lexists(target):
        require(disk.identity(path)==record['file'] and path.stat().st_nlink == 1
                and disk.digest(path)==record['sha256'],
                'Interrupted copy changed')
        os.link(path,target,follow_symlinks=False)
    require(disk.identity(target)==record['file'] and disk.digest(target)==record['sha256'],
            'Refusing foreign or changed disk')
    if os.path.lexists(path):
        # Even on resume, commit the second name before dropping the first.
        _sync_directory(target.parent)
        require(disk.identity(target)==disk.identity(path)==record['file'] and target.stat().st_nlink == 2,
                'Temporary link changed')
        path.unlink()
    require(target.stat().st_nlink==1, 'Unexpected additional disk links')
    subprocess.run(['restorecon',str(target)],check=True,timeout=30)
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        require([st.st_dev, st.st_ino] == record['file'] and st.st_nlink == 1,
                'Published disk changed')
        os.fsync(fd)
    finally:
        os.close(fd)
    _sync_directory(target.parent)


def register(source, checksum, config):
    check_autostart()
    check(config)
    bdf = config['USB_PCI_BDF']
    require(re.fullmatch('[a-f0-9]{64}',checksum), 'Invalid disk SHA-256')
    require(disk.identity(source) and disk.digest(source)==checksum,'Build changed')
    if disk.RECORD.exists():
        record = disk.read()
        require(record['config']==config and record['sha256']==checksum and
                record['phase'] in ('pending','registered'), 'Previous registration differs or already booted')
    else:
        require(not present() and not os.path.lexists(disk.DISK), 'Existing sys-net or disk without receipt')
        record = dict(config=config,sha256=checksum,uuid=str(uuid.uuid4()),phase='pending',
                      wifi_control=disk.WIFI_CONTROL,
                      wifi_helper_sha256=disk.digest(Path(__file__).with_name('netvm_wifi.py')))
    xml = xml_for(bdf,record['uuid'])
    domain(xml,'sys-net',bdf)
    with tempfile.NamedTemporaryFile(mode='w',dir=disk.STATE) as spec:
        spec.write(xml)
        spec.flush()
        subprocess.run(['virt-xml-validate',spec.name,'domain'],timeout=20,check=True)
        if present():
            validate_existing(record,bdf)
            require('file' in record and os.path.lexists(disk.DISK), 'Registered disk missing')
        else:
            require(record['phase']=='pending','Previously registered VM disappeared')
        publish(source,record)
        check_autostart()
        check(config)
        network(virsh('net-dumpxml',WAN), WAN)
        require(WAN in virsh('net-list','--name').splitlines(),'WAN inactive')
        if not present():
            require(record['phase']=='pending','Registration changed during validation')
            virsh('define','--validate',spec.name)
        validate_existing(record,bdf)
        disk.save(dict(record,phase='registered'))


if __name__ == '__main__':
    try:
        os.umask(0o077)
        config = dict(zip(('USB_PCI_BDF','USB_PCI_ID','USB_IOMMU_GROUP','USB_PCI_PATH'),sys.argv[3:],strict=True))
        with disk.locked():
            register(Path(sys.argv[1]),sys.argv[2],config)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError,ET.ParseError) as error:
        sys.exit(f'[FAIL] {error}. Существующие диски не перезаписываются.')
