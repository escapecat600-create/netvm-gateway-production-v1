"""Exercise Alpine maintenance on a disposable copy of the selected build, never a VM disk."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))

from pci_audit import require
import sys_net_disk as disk
import update_wifi as update
import parallel_alpine_v2


def snapshot_mounted(source, snapshot):
    """Reproduce needs_recovery without killing a guest or touching a live disk."""
    meta = json.loads(subprocess.check_output(
        ['qemu-img','info','-f','qcow2','--output=json',source],timeout=30))
    require(not meta.get('backing-filename') and not meta.get('snapshots')
            and not meta['format-specific']['data'].get('data-file'),'Нужен самостоятельный образ Alpine')
    subprocess.run(['qemu-img','create','-q','-f','qcow2',snapshot,str(meta['virtual-size'])],
                   check=True,timeout=30)
    update.guestfish(source,'--rw','--format=qcow2','-a',str(snapshot),'run',':',
                     'mount-vfs','rw','ext4','/dev/sda3','/',':','sync',':',
                     'copy-device-to-device','/dev/sda','/dev/sdb','sparse:true',':','sync')
    info = update.guestfish(snapshot,'--ro','run',':','tune2fs-l','/dev/sda3')
    require(any('needs_recovery' in row.split() for row in info if row.startswith('Filesystem features:')),
            'Тестовый снимок не требует воспроизведения журнала')
    print('[OK] На временном снимке воспроизведено состояние ext4 needs_recovery.')


def exercise_copy(build, *, journal=False):
    require(os.geteuid()!=0,'Для лабораторной проверки не нужен root')
    selected = (build/'sys-net-selected').read_text().strip()
    require(re.fullmatch('[a-f0-9]{64}',selected),'Проверьте выбранную сборку Alpine')
    folder = build/'sys-net-stages'/selected
    source = folder/'sys-net.qcow2'
    stamp = disk.qcow.stamp(source)
    entry = (folder/'checksums').read_text().splitlines()[0].split()
    require(len(entry)==2 and entry[1]==source.name,'Проверьте checksums сборки')
    mac = '52:54:00:11:33:77'
    with tempfile.TemporaryDirectory(dir=build) as tmp:
        target = Path(tmp)/source.name
        shutil.copyfile(source,target)
        require(disk.qcow.digest(target)==entry[0] and disk.qcow.stamp(source)==stamp,
                'Контрольная сумма или файл сборки изменились')
        print('[STEP] Отдельная копия сохранённой Alpine без сети и доступа к libvirt')
        wifi, original_config = disk._guest_rows(target,['checksum sha256 '+update.HELPER,
                                                        'checksum sha256 '+update.CONFIG])
        record = {disk.WIFI_SHA:wifi,'phase':'started'}
        backup = Path(tmp)/'original.qcow2'
        if journal:
            snapshot_mounted(target,backup)
        else:
            target.rename(backup)
        digest = disk.digest(backup)
        disk.inspect(backup,wifi,allow_legacy=True)
        helper = update.PARALLEL_SOURCE.read_bytes()
        candidate = Path(tmp)/'candidate.tmp'
        with disk.qcow.copy_checked(backup,candidate,digest):
            update.install_copy(candidate,record,helper,parallel=True,mac=mac)
            expected = hashlib.sha256(helper).hexdigest()
            require(not disk.inspect(candidate,wifi,parallel_sha=expected,mac=mac)
                    and update.check_files(candidate,wifi)==original_config,
                    'Проверка разрешений или профиля на копии Alpine не прошла')
            # Migrate an already enrolled OpenBSD helper without touching the
            # development VM or loading any of its registration credentials.
            second = Path(tmp)/'migration'
            second.mkdir(mode=0o700)
            original = second/'original.qcow2'
            shutil.copyfile(candidate,original)
            old = {**record,disk.PARALLEL_SHA:expected,disk.PARALLEL_MAC:mac}
            peers = {'sys-openbsd':dict(mac=mac,token='1'*32),
                     'sys-netbsd':dict(mac='52:54:00:11:33:88',token='2'*32)}
            new = parallel_alpine_v2.source()
            migrated = second/'candidate.tmp'
            with disk.qcow.copy_checked(original,migrated,disk.digest(original)):
                update.install_copy(migrated,old,new,parallel=True,mac=mac,peers=peers)
                require(not disk.inspect(migrated,wifi,parallel_sha=hashlib.sha256(new).hexdigest(),
                                         mac=mac,peers=peers)
                        and update.check_files(migrated,wifi)==original_config,
                        'Не подтверждена миграция привязок двух узлов на копии Alpine')
                print('[OK] Переход с одного маршрута на две привязки проверен на копии Alpine.')
        require(disk.digest(backup)==digest,'Исходный снимок изменился')
        require(disk.qcow.stamp(source)==stamp,'Сборка изменилась во время теста')
        print('[OK] Права doas, MAC, оба помощника и сохранность профиля Wi-Fi проверены на копии.')


if __name__=='__main__':
    os.umask(0o077)
    require(sys.argv[1:] in ([],['--journal']),'Ожидается только --journal')
    exercise_copy(Path(__file__).resolve().parents[1]/'build',journal=bool(sys.argv[1:]))
