"""Install the OS only into an isolated disk, then publish to the libvirt pool."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

if __name__ == '__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

import admin_key
import endpoint
import firewall_os as guest
import locations
from openbsd_image import ISO_SHA256
from pci_audit import require
from state_file import write_json
from verified_download import fetch, sha256

ISO_URL = 'https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/install80.iso'
BASE = locations.OPENBSD_BASE
PENDING = guest.PENDING


def privileged(*args):
    return subprocess.check_output(['sudo',*map(str,args)],text=True,timeout=240).strip()


def verify_base(digest, path=None):
    path = path or BASE
    privileged('test','!','-L',path)
    privileged('test','-f',path)
    require(privileged('stat','-c','%u:%G:%a',path)=='0:qemu:640',
            'Требуется защищённый базовый образ OpenBSD root:qemu 0640')
    require(privileged('sha256sum',path).split()[0]==digest,'База OpenBSD изменилась')
    info = json.loads(privileged('qemu-img','info','-f','qcow2','--output=json',path))
    require(info['virtual-size']==8*1024**3 and not info.get('backing-filename')
            and not info.get('snapshots') and not info.get('encrypted')
            and not info.get('format-specific',{}).get('data',{}).get('data-file'),
            'Ожидался самостоятельный диск OpenBSD 8 ГиБ')
    privileged('qemu-img','check','-q','-f','qcow2',path)


def stage_prefix(record):
    # Bind the guest key and settings to a root-owned name until the receipt is durable.
    digest = hashlib.sha256(json.dumps(record,sort_keys=True).encode()).hexdigest()
    return BASE.name+'.tmp.'+digest+'.'


def identity(path):
    # Only an absent name produces an empty result. A sudo or lookup error must propagate.
    return privileged('find',BASE.parent,'-mindepth','1','-maxdepth','1',
                      '-name',path.name,'-printf','%y:%i:%n')


def stage_image(root, image, record):
    stage = Path(privileged('mktemp',BASE.parent/(stage_prefix(record)+'XXXXXXXX')))
    try:
        privileged('install','-o','root','-g','qemu','-m','0640',image,stage)
        privileged('restorecon',stage)
        verify_base(record['base_sha256'],stage)
        inode = re.fullmatch(r'f:(\d+):1',identity(stage))
        require(inode,'Неверный тип или лишние ссылки на временный диск OpenBSD')
        # The image and its name must survive before the journal on another filesystem.
        privileged('sync',stage,BASE.parent)
        note = dict(record=record,stage=stage.name,inode=inode[1])
        write_json(root/PENDING,note,replace=False)
        return note
    finally:
        if not os.path.lexists(root/PENDING):
            privileged('unlink',stage)


def check_new(root):
    require(not any(os.path.lexists(root/'infra'/p) for p in
                    ('terraform.tfstate','terraform.tfstate.backup','.terraform.tfstate.lock.info')),
            'Уже есть state. Сборка базового диска остановлена.')


def sync_directory(path):
    directory = os.open(path,os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def finish(root, ep, admin, *, staged=None):
    marker = root/PENDING
    path = root/guest.RECEIPT
    original = marker.lstat()
    note, stamp = guest._read(marker)
    record = note.get('record')
    require((staged is None or note==staged) and set(note)=={'record','stage','inode'}
            and isinstance(note['inode'],str) and re.fullmatch(r'\d+',note['inode'])
            and isinstance(record,dict) and isinstance(record.get('host_key'),str)
            and isinstance(record.get('base_sha256'),str) and re.fullmatch('[a-f0-9]{64}',record['base_sha256'])
            and record==dict(version='8.0',lan_ip=ep.ip,admin=admin,
                             host_key=guest.public_key(record['host_key']),base_sha256=record['base_sha256'])
            and record['host_key']!=admin and isinstance(note['stage'],str)
            and re.fullmatch(re.escape(stage_prefix(record))+'[a-zA-Z0-9]{8}',note['stage']),
            'Повреждён журнал публикации OpenBSD или изменились её параметры')
    stage = BASE.parent/note['stage']
    temporary, published = identity(stage),identity(BASE)
    saved = os.path.lexists(path)
    expected = f"f:{note['inode']}:{2 if temporary and published else 1}"
    require((temporary or saved) and (published or not saved)
            and all(value==expected for value in (temporary,published) if value),
            'Диски OpenBSD не соответствуют журналу. Проверьте копию и профиль установки.')
    if saved:
        require(guest.receipt(ep,admin,root)==record,'Запись OpenBSD отличается от журнала')
    if staged is None:
        # A previous attempt could have linked the journal or receipt but failed on fsync.
        sync_directory(marker.parent)

    def unchanged():
        check_new(root)
        require(guest.current(root)=='openbsd' and ep==endpoint.selected(root)
                and admin==guest.public_key(admin_key.public_key().read_text())
                and os.path.samestat(original,marker.lstat()) and guest._read(marker)[1]==stamp,
                'Во время публикации изменились профиль или журнал OpenBSD')

    if not published:
        if staged is None:
            verify_base(record['base_sha256'],stage)
        unchanged()
        require(not os.path.lexists(path) and identity(stage)==expected,
                'Перед публикацией изменились запись или диск OpenBSD')
        privileged('ln','-T',stage,BASE)
    verify_base(record['base_sha256'])
    require(identity(BASE)==f"f:{note['inode']}:{2 if temporary else 1}",'Подменён диск OpenBSD')
    privileged('restorecon',BASE)
    privileged('sync',BASE,BASE.parent)
    unchanged()
    if not saved:
        write_json(path,record,replace=False)
    require(guest.receipt(ep,admin,root)==record,'Запись OpenBSD отличается от журнала')
    if temporary:
        require(identity(stage)==identity(BASE)==f"f:{note['inode']}:2",'Изменились ссылки на диск OpenBSD')
        privileged('unlink',stage)
        privileged('sync',BASE.parent)
    unchanged()
    marker.unlink()
    sync_directory(marker.parent)


def prepare(root):
    require(os.geteuid()!=0 and guest.current(root)=='openbsd','Запустите --setup от пользователя для OpenBSD')
    check_new(root)
    ep = endpoint.selected(root)
    admin = guest.public_key(admin_key.public_key().read_text())
    path = root/guest.RECEIPT
    if os.path.lexists(root/PENDING):
        print('[INFO] Обнаружена прерванная публикация OpenBSD. Проверяю диск и журнал.')
        finish(root,ep,admin)
        print('[OK] Публикация OpenBSD завершена с исходным ключом SSH.')
        return
    if os.path.lexists(path):
        record = guest.receipt(ep,admin,root)
        verify_base(record['base_sha256'])
        print('[OK] Проверена существующая персональная база OpenBSD.')
        return
    privileged('test','!','-e',BASE)
    privileged('test','!','-L',BASE)
    privileged('getent','group','qemu')
    iso = fetch(root,ISO_URL,ISO_SHA256)
    import openbsd_image
    with tempfile.TemporaryDirectory(prefix='openbsd-',dir=root/'build') as temp:
        image = Path(temp)/'base.qcow2'
        key = guest.public_key(openbsd_image.build(iso,image,ep.ip,admin))
        require(key!=admin and image.is_file() and image.resolve(strict=True)==image
                and guest.current(root)=='openbsd' and ep==endpoint.selected(root)
                and admin==guest.public_key(admin_key.public_key().read_text()),
                'В процессе установки изменились параметры OpenBSD')
        record = dict(version='8.0',lan_ip=ep.ip,admin=admin,host_key=key,base_sha256=sha256(image))
        check_new(root)
        require(not os.path.lexists(path),'Во время сборки появилась другая запись OpenBSD')
        privileged('test','!','-e',BASE)
        privileged('test','!','-L',BASE)
        staged = stage_image(root,image,record)
        finish(root,ep,admin,staged=staged)
        print('[OK] Базовый диск OpenBSD проверен. Ключ SSH будет отдельно сверен с работающей ВМ.')


if __name__ == '__main__':
    try:
        prepare(guest.ROOT)
    except (ValueError,RuntimeError,TimeoutError,KeyError,OSError,subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] OpenBSD. {error}. Существующие диски не заменяются.')
