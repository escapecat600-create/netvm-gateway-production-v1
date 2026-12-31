"""Audit an independent FFS2 copy with the release ramdisk and no guest writes."""
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import tempfile
import time

import openbsd_rescue
import qcow_recovery
from pci_audit import require
from resilience import parent_watch


# The 8 GiB layout of the registered image. The ramdisk emits only counters
# and fixed markers: fsck output may contain private guest file names.
SCRIPT = r"""set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
umount /mnt2
if [ ! -c /dev/rsd0c ]; then (cd /dev && sh MAKEDEV sd0); fi
command -v fsck_ffs >/dev/null
mounts=$(mount)
while read -r device rest; do
    case "$device" in /dev/sd0*|/dev/rsd0*) exit 1 ;; esac
done <<MOUNTS
$mounts
MOUNTS
label=$(disklabel sd0)
parts=
while read -r part size offset fstype rest; do
    case "$part" in
        [a-p]:) ;;
        *) continue ;;
    esac
    case "$part $size $offset $fstype" in
        'a: 2227808 64 4.2BSD'|'c: 16777216 0 unused'|\
        'd: 6291456 2752160 4.2BSD'|'e: 4194304 9043616 4.2BSD') ;;
        *) exit 1 ;;
    esac
    parts="$parts${part%:}"
done <<LABEL
$label
LABEL
test "$parts" = acde
echo NETVM_LABEL
for part in a d e; do
    test -c /dev/rsd0"$part"
    rc=0 phases=0 ro=0 clean=0 summary=0 issue=0
    fsck_ffs -fn /dev/rsd0"$part" </dev/null >/tmp/check 2>&1 || rc=$?
    while IFS= read -r line; do
        case "$line" in
            "** /dev/rsd0$part (NO WRITE)") ro=1 ;;
            '** File system is already clean') clean=1 ;;
            '** Last Mounted on /'*) ;;
            '** Phase '[1-5]' - '*)
                n=${line#'** Phase '}
                phases="$phases${n%% *}" ;;
            [0-9]*' files, '*' used, '*' free ('*' fragmentation)') summary=1 ;;
            '') ;;
            *) issue=1 ;;
        esac
    done </tmp/check
    echo "NETVM_FFS $part $rc $phases $ro $clean $summary $issue"
done
test "$(disklabel sd0)" = "$label"
echo NETVM_DONE
reboot
"""


def _command(fd):
    cmd = openbsd_rescue._command(False,scratch=False)
    slot = cmd.index('file=../disk.qcow2,if=virtio,format=qcow2')
    cmd[slot] = f'file=/proc/self/fd/{fd},if=virtio,format=qcow2,readonly=on'
    return cmd


def _result(console):
    lines = console.replace(b'\r',b'').splitlines()
    markers = [line for line in lines if line.startswith(b'NETVM_')]
    require(len(markers)==5 and markers[0]==b'NETVM_LABEL' and markers[-1]==b'NETVM_DONE'
            and b'panic:' not in console
            and any(re.fullmatch(rb'syncing disks\.\.\.( \d+)* done',line)
                    for line in lines[lines.index(b'NETVM_DONE')+1:]),
            'Не подтверждены разметка, все разделы и завершение проверки FFS')
    result = {}
    for part,line in zip('ade',markers[1:-1],strict=True):
        match = re.fullmatch(rb'NETVM_FFS ([ade]) (\d{1,3}) (0[1-5]{0,10}) ([01]) ([01]) ([01]) ([01])',line)
        require(match and match[1]==part.encode(),f'Не подтверждён раздел FFS {part}')
        rc,phases,ro,clean,summary,issue = (v.decode() for v in match.groups()[1:])
        if (rc,phases,ro,clean,summary,issue)==('0','012345','1','1','1','0'):
            result[part] = 'PASS'
        else:
            result[part] = (f'FAIL rc={rc} phases={phases[1:] or "-"} ro={ro} '
                            f'clean={clean} summary={summary} issue={issue}')
    require(all(v=='PASS' for v in result.values()),
            'FFS ' + ', '.join(f'{k}={v}' for k,v in result.items()))
    return result


def _session(work,fd):
    prompts = [(b'(S)hell? ',b's\r'),
               (b'\n# ',b'mount -t cd9660 /dev/cd0a /mnt2 && cp /mnt2/rescue /tmp/r && '
                          b'sh /tmp/r; echo NETVM_ERROR_$?\r')]
    console = bytearray()
    deadline = time.monotonic()+240
    with subprocess.Popen(_command(fd),cwd=work,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT,pass_fds=(fd,),preexec_fn=parent_watch()) as proc:
        try:
            while True:
                left = deadline-time.monotonic()
                require(left>0 and select.select([proc.stdout],[],[],left)[0],
                        'Истекло время проверки FFS')
                chunk = os.read(proc.stdout.fileno(),16384)
                if not chunk:
                    break
                console.extend(chunk)
                require(len(console)<=1024*1024 and b'panic:' not in console
                        and not re.search(rb'\nNETVM_ERROR_\d+',console),
                        'Ошибка загрузки, разметки или проверки FFS в bsd.rd')
                if prompts and prompts[0][0] in console:
                    proc.stdin.write(prompts.pop(0)[1])
                    proc.stdin.flush()
                    if not prompts:
                        deadline = time.monotonic()+600
            require(proc.wait(timeout=10)==0 and not prompts,'Не завершена загрузка bsd.rd')
            return _result(bytes(console))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def check(image: Path, work: Path) -> dict[str,str]:
    """Use a private, standalone copy and a new, empty private scratch directory."""
    require(os.geteuid()!=0,'Проверка FFS выполняется без root')
    image,work = image.absolute(),work.absolute()
    before = qcow_recovery.stamp(image)
    for path in (image,work):
        info = path.lstat()
        require(path.resolve(strict=True)==path and info.st_uid==os.geteuid()
                and not info.st_mode & 0o077,'Нужны закрытая копия и закрытый каталог')
    require(stat.S_ISDIR(work.lstat().st_mode) and not any(work.iterdir()),
            'Нужен пустой каталог для проверки FFS')
    try:
        with image.open('rb') as disk, tempfile.TemporaryDirectory(dir=work) as tmp:
            require(os.path.samestat(image.lstat(),os.fstat(disk.fileno()))
                    and qcow_recovery.image_info(image,None)[0]==8*1024**3,
                    'Нужна отдельная копия QCOW2 объёмом 8 ГиБ')
            qcow_recovery.check(image)
            openbsd_rescue._media(Path(tmp),SCRIPT)
            require(qcow_recovery.stamp(image)==before,'Подмена копии FFS до проверки')
            result = _session(Path(tmp),disk.fileno())
            require(qcow_recovery.stamp(image)==before,'Копия FFS изменилась во время проверки')
            return result
    except (OSError,subprocess.SubprocessError) as error:
        raise RuntimeError(f'Проверка копии FFS прервана ({type(error).__name__})') from None
