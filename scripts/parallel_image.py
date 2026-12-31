"""Prepare a private standalone gateway disk without modifying libvirt."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

import admin_key
import development
import firewall_os
import parallel_service
import parallel_platform
import parallel_profile as profiles
from pci_audit import require
import service_state
from state_file import write_json
from verified_download import sha256


def validate_image(path):
    info = json.loads(subprocess.check_output(
        ['qemu-img','info','--output=json','-f','qcow2',path], timeout=60))
    validate_info(info)
    subprocess.run(['qemu-img','check','-q','-f','qcow2',path],check=True,timeout=180)


def validate_info(info):
    require(info['virtual-size']==8*1024**3 and not info.get('backing-filename')
            and not info.get('snapshots') and not info.get('encrypted')
            and not info.get('format-specific',{}).get('data',{}).get('data-file'),
            'Ожидался отдельный QCOW2 8 ГиБ без внешних файлов.')


def verify_bundle(profile):
    p = profiles.for_profile(profile)
    record,digest = p.receipt(profile)
    image = p.BUNDLE/'base.qcow2'
    st = image.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
            and not st.st_mode & 0o077 and sha256(image)==record['sha256'],
            f'Изменился исходный образ {p.NAME}. Пересоздание запрещено.')
    validate_image(image)
    return record,digest


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(*, ip=None, port=None, node='sys-openbsd', base_only=False):
    p = profiles.for_node(node)
    platform = parallel_platform.resolve(p.node)
    require(os.geteuid()!=0,'Сборка выполняется обычным пользователем.')
    p.check_manifest()
    # The primary stack already created this lock. Share it without requesting
    # sudo, changing the transition journal or calling any networking tools.
    with development.LOCK.open('rb') as lock, service_state.setup_lock():
        fcntl.flock(lock,fcntl.LOCK_SH | fcntl.LOCK_NB)
        development.check_markers()
        key = admin_key.prepare()
        admin = firewall_os.public_key(key.read_text())
        profile = p.select(admin,ip=ip,port=port)
        print('[SOCKS] FreeBSD',profile['primary'],p.NAME,p.pair(profile).uri,flush=True)
        if not os.path.lexists(p.BUNDLE):
            require(not os.path.lexists(p.BINDING),'Не найдена исходная база для зарегистрированной ВМ.')
            require(shutil.disk_usage(p.DIRECTORY).free >= 6*1024**3,
                    'Для автономной сборки нужно не менее 6 ГиБ свободного места.')
            with tempfile.TemporaryDirectory(dir=p.DIRECTORY) as staging:
                folder = Path(staging)/'image'
                folder.mkdir(mode=0o700)
                image = folder/'base.qcow2'
                host = platform.build(p.ROOT,image,profile['ip'],admin,node=p.node)
                require(firewall_os.public_key(host)==host and host!=admin and p.load()==profile
                        and firewall_os.public_key(key.read_text())==admin, f'Сменились параметры сборки {p.NAME}')
                sync(image)
                write_json(folder/'receipt.json',dict(profile=profile,host_key=host,sha256=sha256(image),
                                                      wan=p.WAN),replace=False)
                require(not os.path.lexists(p.BUNDLE),'Во время сборки появился другой диск')
                folder.rename(p.BUNDLE)
                sync(p.DIRECTORY)
        verify_bundle(profile)
        if not base_only:
            parallel_service.prepare(p)
        print(f'[OK] Подготовлен образ {p.NAME}. Сети и работающие ВМ не менялись.')


if __name__=='__main__':
    import argparse
    parser = argparse.ArgumentParser(allow_abbrev=False)
    profiles.node_argument(parser)
    parser.add_argument('--base-only',action='store_true',help='Подготовить только базовую ОС без пакетов службы')
    parser.add_argument('--socks-ip')
    parser.add_argument('--socks-port',type=int)
    flags = parser.parse_args()
    try:
        prepare(ip=flags.socks_ip,port=flags.socks_port,node=flags.node,base_only=flags.base_only)
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] Подготовка {flags.node}. {error}')
