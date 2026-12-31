"""Check the registered FFS2 layout on a standalone, offline image copy."""
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import qcow_recovery
from netbsd_image import _media
from pci_audit import require
from resilience import parent_watch

ISO = Path(__file__).resolve().parents[1]/'build/releases/NetBSD-11.1-amd64.iso'

# Only the pinned CD runs code. Neither mount nor boot the disk under test.
SCRIPT = r"""set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
test "$(uname -r)" = 11.1
mounts=$(mount)
echo "$mounts" | grep -q '^root_device on / type cd9660 (read-only,'
if echo "$mounts" | grep -Eq '^/dev/r?ld0'; then exit 1; fi
echo NETVM_LABEL
label=$(disklabel ld0)
test "$(disklabel -r -n ld0)" = "$label"
echo "$label" | grep -qx 'bytes/sector: 512'
echo "$label" | grep -qx 'total sectors: 16777216'
echo "$label" | grep -qx '4 partitions:'
parts=$(echo "$label" | awk '/^[[:space:]]*[a-z]:/ {print $1,$2,$3,$4}')
test "$parts" = "a: 16777216 0 4.2BSD
c: 16777216 0 unused
d: 16777216 0 unused"
# FFS2 superblock at 65536, magic at +1372, fs_clean at +209.
# Raw-device reads use whole sectors.
magic=$(dd if=/dev/rld0a bs=512 skip=130 count=1 2>/dev/null |
    dd bs=1 skip=348 count=4 2>/dev/null | od -An -tx1 | tr -d '[:space:]')
test "$magic" = 19015419
clean=$(dd if=/dev/rld0a bs=512 skip=128 count=1 2>/dev/null |
    dd bs=1 skip=209 count=1 2>/dev/null | od -An -tx1 | tr -d '[:space:]')
echo "NETVM_CHECK_A_$clean"
rc=0
fsck_ffs -fn /dev/rld0a </dev/null || rc=$?
echo "NETVM_RC_$rc"
poweroff -nq
"""

PHASES = [b'** Phase 1 - Check Blocks and Sizes', b'** Phase 2 - Check Pathnames',
          b'** Phase 3 - Check Connectivity', b'** Phase 4 - Check Reference Counts',
          b'** Phase 5 - Check Cyl groups']
TOTALS = rb'\d+ files, \d+ used, \d+ free \(\d+ frags, \d+ blocks, \d+\.\d+% fragmentation\)'
WARNINGS = {b'FREE BLK COUNT(S) WRONG IN SUPERBLK':'free_blocks',
            b'SUMMARY INFORMATION BAD':'summary', b'BLK(S) MISSING IN BIT MAPS':'bitmap',
            b'INCORRECT BLOCK COUNT':'block_count', b'LINK COUNT':'link_count',
            b'UNREF':'unreferenced', b'UNRESOLVED INCONSISTENCIES':'unresolved',
            b'RERUN FSCK':'rerun', b'REPLAYING JOURNAL':'journal_replay'}


def _command(fd):
    return ['qemu-system-x86_64','-machine','q35','-accel','tcg','-cpu','max','-m','1024',
            '-nic','none','-display','none','-serial','stdio','-monitor','none',
            '-nodefaults','-no-user-config','-no-reboot',
            '-drive',f'file=/proc/self/fd/{fd},if=virtio,format=qcow2,readonly=on',
            '-boot','order=d,strict=on','-cdrom','boot.iso']


def _result(console):
    lines = console.replace(b'\r',b'').splitlines()
    markers = [line for line in lines if line.startswith(b'NETVM_')]
    require(b'panic:' not in console and len(markers)==3 and markers[0]==b'NETVM_LABEL'
            and re.fullmatch(rb'NETVM_CHECK_A_[0-9a-f]{2}',markers[1]),
            'Не подтверждены загрузка с CD, разметка и FFS2 раздела a')
    require(re.fullmatch(rb'NETVM_RC_[0-9]{1,3}',markers[-1]) and
            any(b'entering state S5' in line for line in lines[lines.index(markers[-1])+1:]),
            'Нет подтверждения fsck_ffs или штатного выключения')
    report = lines[lines.index(markers[1])+1:lines.index(markers[2])]
    flag,rc = markers[1][-2:].decode(),markers[-1][9:].decode()
    require(report[:1]==[b'** /dev/rld0a (NO WRITE)'],'Не подтверждён режим чтения раздела a')
    # NetBSD can return success even when the operator declined a repair.
    # Require the complete, warning-free output of the pinned release.
    clean = report[1:2]==[b'** File system is already clean']
    body = report[2 if clean else 1:]
    phases = sum(line in body for line in PHASES)
    status = 'FAIL'
    if rc=='0' and body[:-1]==[b'** Last Mounted on /',*PHASES] and re.fullmatch(TOTALS,body[-1]):
        if clean and flag=='01':
            status = 'PASS'
        elif not clean and flag in ('00','02'):
            status = 'UNCLEAN'
    warnings = [name for pattern,name in WARNINGS.items() if any(pattern in line.upper() for line in body)]
    notes = ','.join(warnings) or ('unclassified' if status=='FAIL' else 'none')
    return status, (f'a FFS2 fsck_ffs -fn NO WRITE phases={phases}/5 rc={rc} fs_clean=0x{flag} '
                    f'already_clean={int(clean)} warnings={notes} {status}')


def _session(image, work, before):
    with image.open('rb') as disk, tempfile.TemporaryDirectory(dir=work) as tmp:
        require(os.path.samestat(image.lstat(),os.fstat(disk.fileno()))
                and qcow_recovery.image_info(image,None)[0]==8*1024**3,
                'Нужна отдельная копия QCOW2 объёмом 8 ГиБ')
        qcow_recovery.check(image)
        _media(Path(tmp),ISO,SCRIPT)
        require(qcow_recovery.stamp(image)==before,'Подмена копии FFS2 до проверки')
        result = subprocess.run(_command(disk.fileno()),pass_fds=(disk.fileno(),),cwd=tmp,
                                stdin=subprocess.DEVNULL,capture_output=True,timeout=360,
                                preexec_fn=parent_watch())
        require(result.returncode==0,'Ошибка QEMU при проверке FFS2')
        require(qcow_recovery.stamp(image)==before,'Копия изменилась во время проверки FFS2')
        return _result(result.stdout)


def check(image: Path, work: Path) -> dict[str,str]:
    """Run as the owner of the verified copy. Only a fixed summary is retained."""
    work, image = work.absolute(), image.absolute()
    require(os.geteuid()!=0,'Проверка FFS2 выполняется без root')
    try:
        before = qcow_recovery.stamp(image)
        for path in (image,work):
            info = path.lstat()
            require(path.resolve(strict=True)==path and info.st_uid==os.geteuid()
                    and not info.st_mode & 0o077,'Нужны закрытая копия и закрытый каталог')
        require(stat.S_ISDIR(work.lstat().st_mode) and not any(work.iterdir()),
                'Нужен пустой каталог для проверки FFS2')
        with (work/'summary.txt').open('x') as out:
            try:
                status,summary = _session(image,work,before)
            except (OSError,ValueError,subprocess.SubprocessError):
                out.write('a FFS2 FAIL\n')
                raise
            print(summary,file=out)
            require(status=='PASS','Нужна сверка. '+summary)
    except (OSError,subprocess.SubprocessError) as error:
        raise RuntimeError(f'Проверка FFS2 раздела a прервана ({type(error).__name__})') from None
    return {'a':'PASS'}
