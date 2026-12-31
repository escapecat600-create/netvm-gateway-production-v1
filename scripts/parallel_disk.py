"""Publish the independent working disk once. No libvirt pool refresh."""
import json
import os
from pathlib import Path
import re
import subprocess

import parallel_image
from parallel_profile import for_profile, mac
from pci_audit import require
from prepare_openbsd import identity, privileged, verify_base
from state_file import write_json


def machine(profile, fw, net):
    lan = Path('/sys/class/net/virbr-netvm/address').read_text().strip()
    require(re.fullmatch(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}',lan) and not int(lan[:2],16)&1
            and lan!='00:00:00:00:00:00','Не подтверждён MAC LAN Fedora')
    return dict(primary_uuid=fw,net_uuid=net,lan_peer=lan,wan_peer=mac(profile['uuid'],'alpine'))


def verify(profile, peers, *, running, allow_leaks=False):
    p = for_profile(profile)
    record = p.binding(profile)
    require(all(record[key]==value for key,value in peers.items()),
            'Сменились UUID основной ВМ, Alpine или адреса соседей дополнительной ВМ')
    expected = f"f:{record['inode']}:1"
    require(identity(p.DISK)==expected, 'Проверьте тип, inode и количество ссылок диска дополнительной ВМ')
    if not running:
        info = json.loads(privileged('qemu-img','info','-f','qcow2','--output=json',p.DISK))
        parallel_image.validate_info(info)
        if allow_leaks:
            # Only the read-only original of an explicit restore from base may
            # have leaked clusters. No exception for corruption or check errors.
            from qcow_recovery import checked_report
            try:
                output = privileged('qemu-img','check','-f','qcow2','--output=json',p.DISK)
            except subprocess.CalledProcessError as error:
                if error.returncode!=3 or not error.output:
                    raise
                count = checked_report(p.DISK,error.output,leaking=True)
                print(f'[INFO] Утечки кластеров на исходном диске ({count}). Оригинал останется без изменений.')
            else:
                checked_report(p.DISK,output)
        else:
            privileged('qemu-img','check','-q','-f','qcow2',p.DISK)
        require(identity(p.DISK)==expected,'Диск дополнительной ВМ изменился при проверке')
    return record


def provision(profile, peers):
    p = for_profile(profile)
    if not os.path.lexists(p.BINDING):
        record, digest = parallel_image.verify_bundle(profile)
        if not identity(p.DISK):
            stage = Path(privileged('mktemp',p.DISK.parent/(p.DISK.name+'.tmp.XXXXXXXX')))
            require(stage.parent==p.DISK.parent and re.fullmatch(re.escape(p.DISK.name)+r'\.tmp\.[a-zA-Z0-9]{8}',stage.name),
                    'Некорректное имя временного диска дополнительной ВМ')
            try:
                privileged('install','-o','root','-g','qemu','-m','0640',p.BUNDLE/'base.qcow2',stage)
                privileged('restorecon',stage)
                verify_base(record['sha256'],stage)
                privileged('sync',stage)
                require(p.load()==profile and p.receipt(profile)==(record,digest),'Сменился профиль дополнительной ВМ')
                # Same directory, never overwrite a file that appeared during the copy.
                privileged('mv','-nT',stage,p.DISK)
                require(not identity(stage),'Появился чужой диск дополнительной ВМ, публикация отменена')
            finally:
                if identity(stage):
                    privileged('unlink',stage)
        # A crash before publishing disk.json can leave only an unused, pristine copy.
        disk = re.fullmatch(r'f:(\d+):1',identity(p.DISK))
        require(disk,'Неожиданный тип или лишняя ссылка на новый диск дополнительной ВМ')
        verify_base(record['sha256'],p.DISK)
        privileged('restorecon',p.DISK)
        privileged('sync',p.DISK,p.DISK.parent)
        require(identity(p.DISK)==disk[0] and p.load()==profile and p.receipt(profile)==(record,digest),
                'Профиль или диск изменился до регистрации')
        write_json(p.BINDING,dict(peers,receipt=digest,inode=disk[1]),replace=False)
    return verify(profile,peers,running=False)
