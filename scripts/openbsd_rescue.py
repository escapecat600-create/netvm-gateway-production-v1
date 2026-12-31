"""Repair a disposable OpenBSD disk in the release ramdisk. Never open a live VM."""
import hashlib
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess
import tempfile
import time

import endpoint
import openbsd_image
from pci_audit import require

ISO = Path(__file__).resolve().parents[1]/'build/releases/install80.iso'
BOOT = 'set tty com0\nboot /8.0/amd64/bsd.rd\n'
STAGES = ('RAMDISK','LABEL','REPAIR','VERIFY','MOUNT','IDENTITY','UNMOUNT','DONE')


def _scratch(work):
    # The release ramdisk lacks mount_mfs. Give only this run a blank device.
    marker = os.urandom(32).hex()
    with (work/'dev.raw').open('xb') as disk:
        os.fchmod(disk.fileno(),0o600)
        disk.write(marker.encode().ljust(512,b'\n'))
        disk.truncate(16*1024**2)
    return marker


def _script(profile,host_key,marker):
    ip = endpoint.validated(profile['ip'],profile['port']).ip
    key = openbsd_image._key(host_key)
    require(re.fullmatch('[a-f0-9]{64}',marker),'Неверная метка временного диска')
    return r"""set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
echo NETVM_RAMDISK
umount /mnt2
if [ ! -c /dev/rsd0c ]; then (cd /dev && sh MAKEDEV sd0); fi
if [ ! -c /dev/rsd1c ]; then (cd /dev && sh MAKEDEV sd1); fi
command -v fsck_ffs >/dev/null
mounts=$(mount)
while read -r device rest; do
    case "$device" in /dev/sd[01]*|/dev/rsd[01]*) exit 1 ;; esac
done <<MOUNTS
$mounts
MOUNTS
echo NETVM_LABEL
label=$(disklabel sd0)
parts=
while read -r part size offset fstype rest; do
    [ "$fstype" = 4.2BSD ] || continue
    case "$part" in [ad-p]:) part=${part%:} ;; *) exit 1 ;; esac
    for number in "$size" "$offset"; do
        case "$number" in ''|*[!0-9]*|0*) exit 1 ;; esac
    done
    case "$parts " in *" $part "*) exit 1 ;; esac
    parts="$parts $part"
done <<LABEL
$label
LABEL
case "$parts " in *" a "*) ;; *) exit 1 ;; esac
# Never format a partition from the guest. The second drive must be the
# unpartitioned 16 MiB scratch bearing the fresh marker from this very ISO.
scratch=$(disklabel sd1)
raw=
while read -r part size offset fstype rest; do
    case "$part $size $offset $fstype" in
        'c: 32768 0 unused') test -z "$raw"; raw=1 ;;
        [a-p]:*) exit 1 ;;
    esac
done <<SCRATCH
$scratch
SCRATCH
test "$raw" = 1
test "$(dd if=/dev/rsd1c bs=512 count=1 2>/dev/null)" = '@SCRATCH@'
echo NETVM_REPAIR
for part in $parts; do
    test -c /dev/rsd0"$part"
    fsck_ffs -fy /dev/rsd0"$part" </dev/null >/dev/null 2>&1
done
sync
echo NETVM_VERIFY
for part in $parts; do
    fsck_ffs -fn /dev/rsd0"$part" </dev/null >/tmp/check 2>&1
    for phase in 1 2 3 4 5; do
        grep -Fq "Phase $phase " /tmp/check
    done
    while IFS= read -r line; do
        case "$line" in *'?'*|*MODIFIED*|*INCONSISTEN*|*UNRESOLVED*) exit 1 ;; esac
    done </tmp/check
done
test "$(disklabel sd0)" = "$label"
echo NETVM_MOUNT
mount -t ffs -o ro,nodev,nosuid,noexec /dev/sd0a /mnt
echo NETVM_IDENTITY
for file in /mnt/etc /mnt/etc/ssh /mnt/etc/hostname.vio0 /mnt/etc/ssh/ssh_host_ed25519_key.pub; do
    test ! -L "$file"
done
test -f /mnt/etc/hostname.vio0
test -f /mnt/etc/ssh/ssh_host_ed25519_key.pub
test "$(cat /mnt/etc/hostname.vio0)" = 'inet @IP@ 255.255.255.0'
{
    read -r kind key comment
    test "$kind $key" = '@KEY@'
    if read -r extra; then exit 1; fi
} </mnt/etc/ssh/ssh_host_ed25519_key.pub
# A clean FFS can still have damaged executables. Check the installed tools
# inside this networkless guest. Only the release's separate /usr is executable.
check_programs() {
    test -f /mnt/etc/fstab && test ! -L /mnt/etc/fstab || return 1
    test -d /mnt/usr && test ! -L /mnt/usr || return 1
    usr=
    while read -r dev path fs rest; do
        test "$path" = /usr || continue
        test -z "$usr" && test "$fs" = ffs || return 1
        case "$dev" in *.[d-p]) usr=${dev##*.} ;; *) return 1 ;; esac
    done </mnt/etc/fstab
    test -n "$usr" || return 1
    case "$parts " in *" $usr "*) ;; *) return 1 ;; esac
    # sshd -t opens /dev/null. Preserve nodev on both guest partitions.
    test -d /mnt/dev && test ! -L /mnt/dev || return 1
    newfs -q /dev/rsd1c || exit 1
    mount -t ffs -o nosuid,noexec /dev/sd1c /mnt/dev || exit 1
    mknod /mnt/dev/null c 2 2 || exit 1
    umount /mnt/dev || exit 1
    mount -t ffs -o ro,nosuid,noexec /dev/sd1c /mnt/dev || exit 1
    if ! mount -t ffs -o ro,nodev,nosuid /dev/sd0"$usr" /mnt/usr; then
        umount /mnt/dev || exit 1
        return 1
    fi
    ulimit -c 0
    if test "$(chroot /mnt /usr/bin/id -u root 2>/dev/null)" = 0 &&
        chroot /mnt /usr/sbin/sshd -t >/dev/null 2>&1 &&
        proxy_uid=$(chroot /mnt /usr/bin/id -u _netvmproxy 2>/dev/null) &&
        test "$proxy_uid" -gt 0 &&
        test -f /mnt/etc/rc.d/netvmproxy && test ! -L /mnt/etc/rc.d/netvmproxy &&
        grep -Fq '# Managed by NetVM.' /mnt/etc/rc.d/netvmproxy &&
        test -f /mnt/usr/local/sbin/3proxy && test ! -L /mnt/usr/local/sbin/3proxy &&
        test -s /mnt/usr/local/sbin/3proxy && test -x /mnt/usr/local/sbin/3proxy &&
        test -f /mnt/usr/local/etc/3proxy.cfg && test ! -L /mnt/usr/local/etc/3proxy.cfg &&
        test -s /mnt/usr/local/etc/3proxy.cfg; then
        echo GUEST_PROGRAMS_OK
    fi
    umount /mnt/usr || exit 1
    umount /mnt/dev || exit 1
}
check_programs || :
echo NETVM_UNMOUNT
umount /mnt
sync
echo NETVM_DONE
reboot
""".replace('@IP@',ip).replace('@KEY@',key).replace('@SCRATCH@',marker)


def _media(work,script):
    require(ISO.resolve(strict=True)==ISO and ISO.is_file(),'Проверьте локальный install80.iso')
    source = work/'source.iso'
    shutil.copyfile(ISO,source)
    with source.open('rb') as stream:
        require(hashlib.file_digest(stream,'sha256').hexdigest()==openbsd_image.ISO_SHA256,
                'Не совпадает SHA-256 install80.iso')
    (work/'boot.conf').write_text(BOOT)
    (work/'rescue').write_text(script)
    subprocess.run(['xorriso','-indev','source.iso','-outdev','boot.iso',
                    '-compliance','allow_dir_id_ext','-boot_image','any','replay',
                    '-map','boot.conf','/etc/boot.conf','-map','rescue','/rescue'],
                   cwd=work,check=True,timeout=300,capture_output=True)
    source.unlink()


def _verify(console):
    lines = console.replace(b'\r',b'').splitlines()
    markers = [line for line in lines if line.startswith(b'NETVM_')]
    require(b'panic:' not in console and markers==[b'NETVM_'+s.encode() for s in STAGES]
            and any(re.fullmatch(rb'syncing disks\.\.\.( \d+)* done',line)
                    for line in lines[lines.index(b'NETVM_DONE')+1:]),
            'Нет подтверждения всех проверок и штатного завершения OpenBSD')
    return (lines.count(b'GUEST_PROGRAMS_OK')==1 and
            lines.index(b'NETVM_IDENTITY') < lines.index(b'GUEST_PROGRAMS_OK') < lines.index(b'NETVM_UNMOUNT'))


def _command(kvm,*,scratch=True):
    # The fresh media directory is immediately below the private clone.
    cmd = openbsd_image._command(kvm)
    cmd[cmd.index('-boot')+1] = 'order=d,strict=on'
    cmd[cmd.index('file=disk.qcow2,if=virtio,format=qcow2')] = 'file=../disk.qcow2,if=virtio,format=qcow2'
    if scratch:
        cmd += ['-drive','file=dev.raw,if=virtio,format=raw']
    return cmd


def _session(work):
    kvm = os.access('/dev/kvm',os.R_OK | os.W_OK)
    print('[STEP] OpenBSD bsd.rd без сети,', 'KVM' if kvm else 'TCG',flush=True)
    prompts = [(b'(S)hell? ',b's\r'),
               (b'\n# ',b'mount -t cd9660 /dev/cd0a /mnt2 && cp /mnt2/rescue /tmp/r && '
                           b'sh /tmp/r; echo NETVM_ERROR_$?\r')]
    console = bytearray()
    deadline = time.monotonic()+240
    stage = 'BOOT'
    pending = list(STAGES)
    with subprocess.Popen(_command(kvm),cwd=work,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc:
        try:
            while True:
                left = deadline-time.monotonic()
                if left<=0 or not select.select([proc.stdout],[],[],left)[0]:
                    raise TimeoutError(f'Таймаут восстановления OpenBSD на этапе {stage}')
                chunk = os.read(proc.stdout.fileno(),16384)
                if not chunk:
                    break
                console.extend(chunk)
                require(len(console)<=1024*1024,'Слишком большой вывод bsd.rd')
                if prompts and prompts[0][0] in console:
                    proc.stdin.write(prompts.pop(0)[1])
                    proc.stdin.flush()
                    if not prompts:
                        deadline = time.monotonic()+1200
                while pending and b'\nNETVM_'+pending[0].encode()+b'\r' in console:
                    stage = pending.pop(0)
                    print('[OPENBSD]',stage,flush=True)
                require(b'panic:' not in console and not re.search(rb'\nNETVM_ERROR_\d+',console),
                        f'Ошибка восстановления OpenBSD на этапе {stage}')
            require(proc.wait(timeout=10)==0 and not prompts,'Не завершена загрузка OpenBSD bsd.rd')
            return _verify(bytes(console))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def rescue(folder,profile,host_key):
    """The caller supplies a private directory containing only its offline clone."""
    require(os.geteuid()!=0,'Восстановление OpenBSD выполняется без root')
    disk = folder/'disk.qcow2'
    for path,kind in ((folder,stat.S_ISDIR),(disk,stat.S_ISREG)):
        info = path.lstat()
        require(kind(info.st_mode) and path.resolve(strict=True)==path and info.st_uid==os.getuid()
                and not info.st_mode & 0o077 and (path==folder or info.st_nlink==1),
                'Ожидалась отдельная закрытая копия диска в личном каталоге')
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        work = Path(temp)
        script = _script(profile,host_key,_scratch(work))
        _media(work,script)
        return _session(work)
