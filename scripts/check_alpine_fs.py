"""Audit detached Alpine images. Only disposable partition copies may be replayed."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import tempfile

from pci_audit import require
import qcow_recovery as qcow

# Exact sector ranges of the registered GPT. The BIOS partition has no filesystem.
LAYOUT = (
    (2048,241664,'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'),
    (243712,2048,'21686148-6449-6E6F-744E-656564454649'),
    (245760,1851359,'0FC63DAF-8483-4772-8E79-3D69D8477DE4'),
)
PHASES = [
    'Pass 1: Checking inodes, blocks, and sizes',
    'Pass 2: Checking directory structure',
    'Pass 3: Checking directory connectivity',
    'Pass 4: Checking reference counts',
    'Pass 5: Checking group summary information',
]


def layout(table):
    parts = tuple((p.get('start'),p.get('size'),p.get('type')) for p in table.get('partitions',[]))
    require(table.get('label')=='gpt' and table.get('sectorsize')==512
            and table.get('unit')=='sectors' and parts==LAYOUT,
            'Не совпадает разметка GPT для проверки EFI и ext4')


def run(folder,*cmd,check=True):
    return sp.run(cmd,cwd=folder,env={'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C'},
                  stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=180,
                  text=True,errors='replace',check=check)


def _ext4_flags(info):
    fields = {}
    for line in info.splitlines():
        key,_,value = line.partition(':')
        fields.setdefault(key,[]).append(value.strip())
    features = fields.get('Filesystem features',[])
    if (len(features)!=1 or 'has_journal' not in features[0].split()
            or fields.get('Filesystem state')!=['clean'] or fields.get('FS Error count',['0'])!=['0']):
        return None
    return set(features[0].split())


def clean_ext4(info,code,output):
    # e2fsck -fn can exit 0 despite a skipped recovery or a declined repair.
    flags = _ext4_flags(info)
    if flags is None or {'needs_recovery','orphan_present'}.intersection(flags):
        return False
    rows = output.splitlines()
    return (code==0 and len(rows)==7 and rows[0].startswith('e2fsck ')
            and rows[1:6]==PHASES
            and bool(re.fullmatch(r'/: \d+/\d+ files \([0-9.]+% non-contiguous\), \d+/\d+ blocks',rows[6])))


def clean_fat(code,output):
    rows = output.splitlines()
    return (code==0 and len(rows)==2 and rows[0].startswith('fsck.fat ')
            and bool(re.fullmatch(r'efi.fat: \d+ files, \d+/\d+ clusters',rows[1])))


def _dirty_fat(code,output):
    rows = output.splitlines()
    return (code==1 and len(rows)==10 and re.fullmatch(r'fsck\.fat [0-9.]+ \(\d{4}-\d{2}-\d{2}\)',rows[0])
            and clean_fat(0,'\n'.join((rows[0],rows[-1])))
            and rows[1:-1]==[
                'There are differences between boot sector and its backup.',
                'This is mostly harmless. Differences: (offset:original/backup)',
                '  65:01/00',
                '  Not automatically fixing this.',
                'Dirty bit is set. Fs was not properly unmounted and some data may be corrupt.',
                ' Automatically removing dirty bit.',
                '',
                'Leaving filesystem unchanged.'])


def _trial_fat(tmp):
    # The disposable extract is the only file opened for writing. Require
    # identical FAT32 boot sectors except for bit 0 of BS_Reserved1.
    path = Path(tmp)/'efi.fat'
    qcow.stamp(path)
    with path.open('r+b') as out:
        sector = out.read(512)
        require(len(sector)==512 and sector[82:90]==b'FAT32   ' and sector[65]==1
                and int.from_bytes(sector[11:13],'little')==512,'Не подтверждён формат EFI Alpine')
        offset = int.from_bytes(sector[50:52],'little')
        require(0<offset<int.from_bytes(sector[14:16],'little'),'Не найден резервный сектор EFI Alpine')
        out.seek(offset*512)
        require(out.read(512)==sector[:65]+b'\0'+sector[66:],
                'Секторы EFI Alpine различаются помимо флага dirty')
        out.seek(65)
        out.write(b'\0')
    repeat = run(tmp,'fsck.fat','-n','efi.fat',check=False)
    require(clean_fat(repeat.returncode,repeat.stdout),'Повторная проверка EFI на копии Alpine не прошла')


def _trial_journal(tmp):
    # Mount only the extracted raw partition inside libguestfs. Linux replays
    # the journal even with a read-only mount on a writable scratch device.
    path = Path(tmp)/'root.ext4'
    identity = qcow.stamp(path)[:3]
    trial = run(tmp,'env','LIBGUESTFS_BACKEND=direct','guestfish','--rw','--format=raw',
                '-a','root.ext4','run',':','mount-vfs','ro','ext4','/dev/sda','/',
                ':','umount-all',':','sync',check=False)
    require(trial.returncode==0 and not trial.stdout.strip() and qcow.stamp(path)[:3]==identity,
            'Не подтверждено воспроизведение журнала ext4 на копии Alpine')


def _check(image: Path, work: Path, *, startup: bool) -> dict[str,str]:
    image, work = image.absolute(), work.absolute()
    before = qcow.stamp(image)
    require(os.geteuid()!=0 and work.resolve(strict=True)==work and stat.S_ISDIR(work.lstat().st_mode)
            and not any(work.iterdir()) and all(p.stat().st_uid==os.getuid() and not p.stat().st_mode & 0o077
                                               for p in (work,image)), 'Нужны закрытая копия и новый закрытый каталог')
    require(qcow.image_info(image,None)[0]==1<<30,'Не совпадает размер автономной копии')
    qcow.check(image)
    require(shutil.disk_usage(work).free >= 3<<30,'Для проверки нужно 3 ГиБ')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        run(tmp,'qemu-img','convert','-f','qcow2','-O','raw',image,'image.raw')
        require(before==qcow.stamp(image),'Копия изменилась при чтении')
        run(tmp,'sfdisk','--verify','image.raw')
        layout(json.loads(run(tmp,'sfdisk','--json','image.raw').stdout)['partitiontable'])
        for index,name in ((0,'efi.fat'),(2,'root.ext4')):
            start,size,_ = LAYOUT[index]
            run(tmp,'dd','if=image.raw','of='+name,'iflag=skip_bytes,count_bytes','bs=1M',
                'skip='+str(start*512),'count='+str(size*512),'status=none')
            require((Path(tmp)/name).stat().st_size==size*512,'Неполная копия раздела')
        fat=run(tmp,'fsck.fat','-n','efi.fat',check=False)
        dirty = startup and _dirty_fat(fat.returncode,fat.stdout)
        if dirty:
            _trial_fat(tmp)
        info=run(tmp,'tune2fs','-l','root.ext4').stdout
        replay = startup and 'needs_recovery' in (_ext4_flags(info) or set())
        if replay:
            _trial_journal(tmp)
            info=run(tmp,'tune2fs','-l','root.ext4').stdout
        ext=run(tmp,'e2fsck','-fn','root.ext4',check=False)
    require(before==qcow.stamp(image),'Копия изменилась за время проверки')
    status = {'p1':'PASS' if clean_fat(fat.returncode,fat.stdout) else 'FAIL',
              'p3':'PASS' if clean_ext4(info,ext.returncode,ext.stdout) else 'FAIL'}
    if dirty:
        status['p1']='DIRTY_ONLY'
    if replay and status['p3']=='PASS':
        status['p3']='REPLAY_OK'
    lines=[f"p1 EFI {status['p1']} rc={fat.returncode} dirty={'Dirty bit is set' in fat.stdout}",
           f"p3 ext4 {status['p3']} rc={ext.returncode} needs_recovery={'needs_recovery' in info} "
           f"free_blocks_mismatch={'Free blocks count wrong' in ext.stdout}"]
    with (work/'summary.txt').open('x') as out:
        print(*lines,sep='\n',file=out)
    require(status['p1'] in ('PASS','DIRTY_ONLY') and status['p3'] in ('PASS','REPLAY_OK'),
            'Нужна сверка. '+', '.join(lines))
    return status


def check(image: Path, work: Path) -> dict[str,str]:
    """Strict audit. Any pending recovery excludes PASS."""
    return _check(image,work,startup=False)


def startup_check(image: Path, work: Path) -> dict[str,str]:
    """On a verified private snapshot, try only a normal kernel journal replay."""
    return _check(image,work,startup=True)
