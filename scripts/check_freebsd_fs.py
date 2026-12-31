"""Read detached GPT filesystems in a disposable, networkless FreeBSD rescue guest."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile
import time

from pci_audit import require
import qcow_recovery as qcow
from resilience import parent_watch
import trace_freebsd

# The rescue and the disk under test have identical GPT labels. Expose the
# second disk only after the clean rescue root and EFI have already mounted.
PROBE = r"""set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
umask 077
trap 'echo NETVM_END' EXIT
mount -p > /tmp/old
test ! -e /dev/da0
echo NETVM_READY
i=0
while [ ! -c /dev/da0p5 ]; do
    i=$((i + 1))
    [ "$i" -lt 30 ]
    sleep 1
done
sleep 1
geom disk list da0 > /tmp/disk
grep -Eq '^[[:space:]]+ident: netvm-audit$' /tmp/disk
grep -Eq '^[[:space:]]+Mode: r0w0e0$' /tmp/disk
gpart show -p da0 > /tmp/layout
awk '$4=="freebsd-ufs" {ufs++; if ($3!="da0p5") exit 1}
     $4=="efi" {efi++; if ($3!="da0p2") exit 1}
     END {if (ufs!=1 || efi!=1) exit 1}' /tmp/layout
mount -p > /tmp/current
cmp -s /tmp/current /tmp/old
echo NETVM_UNMOUNTED
fsck_msdosfs -n /dev/da0p2 </dev/null >/tmp/efi.log 2>&1 && rc=0 || rc=$?
awk -v rc="$rc" '
    /^\*\* \/dev\/da0p2$/ {dev++; next}
    /^\*\* Phase [1-3] - / {phases=phases $3; next}
    /^[0-9]+ files, .* free \([0-9]+ clusters\)$/ {summary++; next}
    /^MARK FILE SYSTEM CLEAN\? no$/ {prompt++; next}
    /^\*+ FILE SYSTEM IS LEFT MARKED AS DIRTY \*+$/ {dirty++; next}
    NF {extra++}
    END {print "NETVM_EFI",rc,dev+0,phases,summary+0,prompt+0,dirty+0,extra+0}
' /tmp/efi.log
test "$(fstyp /dev/da0p5)" = ufs
dd if=/dev/da0p5 of=/tmp/sb bs=512 skip=128 count=3 2>/dev/null
test "$(od -An -j1372 -N4 -tx4 /tmp/sb | tr -d ' ')" = 19540119
clean=$(od -An -j209 -N1 -tu1 /tmp/sb | tr -d ' ')
fsck_ufs -fn /dev/da0p5 </dev/null >/tmp/ufs.log 2>&1 && rc=0 || rc=$?
awk -v rc="$rc" -v clean="$clean" '
    /^\*\* \/dev\/da0p5 \(NO WRITE\)$/ {dev++; next}
    /^\*\* Last Mounted on \// {next}
    /^\*\* Phase [1-5] - / {phases=phases $3; next}
    /^[0-9]+ files, [0-9]+ used, [0-9]+ free .*fragmentation\)$/ {summary++; next}
    NF {extra++}
    END {print "NETVM_UFS",rc,dev+0,phases,summary+0,extra+0,clean}
' /tmp/ufs.log
mount -p > /tmp/current
cmp -s /tmp/current /tmp/old
echo NETVM_CHECKED
"""


def _media(work, base):
    def run(*cmd):
        sp.run(cmd, check=True, timeout=60, cwd=work, capture_output=True, stdin=sp.DEVNULL)
    run('qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',base,'test.qcow2','8G')
    (work/'meta-data').write_text('instance-id: check-fs\nlocal-hostname: check-fs\n')
    (work/'network-config').write_text('version: 2\nethernets: {}\n')
    command = 'mkdir -p /mnt/test && mount_cd9660 /dev/cd1 /mnt/test && sh /mnt/test/probe.sh >/dev/ttyu0 2>&1'
    (work/'user-data').write_text('#cloud-config\nssh_pwauth: false\nruncmd:\n  - '+command+'\n')
    (work/'probe.sh').write_text(PROBE)
    for out,label,files in [('seed.iso','CIDATA',['user-data','meta-data','network-config']),
                            ('lab.iso','FSCK',['probe.sh'])]:
        run('xorriso','-as','mkisofs','-quiet','-V',label,'-R','-o',out,*files)


def _command(image):
    args = trace_freebsd.command(False)
    block = {'driver':'qcow2', 'node-name':'target', 'read-only':True,
             'file':{'driver':'file','filename':str(image),'read-only':True}}
    return args[:args.index('-netdev')] + [
        '-nic','none','-qmp','stdio','-device','virtio-scsi-pci,id=ctl',
        '-drive','file=lab.iso,if=ide,index=3,media=cdrom,format=raw,readonly=on',
        '-blockdev',json.dumps(block)]


def _session(work, image):
    console = work/'console'
    console.touch(mode=0o600, exist_ok=False)
    attached = False
    with sp.Popen(_command(image), cwd=work, stdin=sp.PIPE, stdout=sp.DEVNULL,
                  stderr=sp.DEVNULL, preexec_fn=parent_watch()) as vm:
        try:
            end = time.monotonic()+300
            while time.monotonic()<end:
                with console.open('rb') as stream:
                    data = stream.read(1024**2)
                require(len(data)<1024**2 and b'panic:' not in data, 'Сбой загрузки лабораторной ВМ')
                if not attached and b'NETVM_READY' in data.splitlines():
                    # Require an independent guest confirmation of hotplug and
                    # write protection. QMP command acceptance alone is insufficient.
                    device = {'driver':'scsi-hd','drive':'target','bus':'ctl.0','serial':'netvm-audit'}
                    for cmd in [{'execute':'qmp_capabilities'},{'execute':'device_add','arguments':device}]:
                        vm.stdin.write(json.dumps(cmd).encode()+b'\n')
                    vm.stdin.flush()
                    attached = True
                if attached and b'NETVM_END' in data.splitlines():
                    return data
                require(vm.poll() is None,'Нет подтверждения завершения fsck')
                time.sleep(.25)
            raise ValueError('Таймаут проверки размонтированных разделов')
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=10)
                except sp.TimeoutExpired:
                    vm.kill()
                    vm.wait()


def _results(data):
    lines = data.splitlines()
    markers = [line for line in lines if line.startswith(b'NETVM_')]
    require(len(markers)==6 and markers[:2]==[b'NETVM_READY',b'NETVM_UNMOUNTED']
            and markers[-2:]==[b'NETVM_CHECKED',b'NETVM_END']
            and b'da0: Write Protected' in lines[lines.index(markers[0]):lines.index(markers[1])]
            and b'panic:' not in data, 'Нет подтверждения защиты SCSI или проверки обоих разделов')
    efi,ufs = markers[2:4]
    require(re.fullmatch(rb'NETVM_EFI \d+ 1 123 1 \d+ \d+ \d+',efi)
            and re.fullmatch(rb'NETVM_UFS \d+ 1 12345 1 \d+ [01]',ufs),
            'Нет подтверждения всех фаз fsck на p2 и p5')
    fat = 'PASS' if efi==b'NETVM_EFI 0 1 123 1 0 0 0' else 'FAIL'
    if efi==b'NETVM_EFI 8 1 123 1 1 1 0':
        fat = 'DIRTY'
    clean = int(ufs.split()[-1])
    ufs_status = 'PASS' if clean else 'UNCLEAN'
    if not ufs.startswith(b'NETVM_UFS 0 1 12345 1 0 '):
        ufs_status = 'FAIL'
    outcomes = {'p2':fat, 'p5':ufs_status}
    return outcomes, f'p2 EFI fsck_msdosfs -n rc={int(efi.split()[1])} phases=3/3 {fat}\n' + \
        f'p5 UFS2 fsck_ufs -fn rc={int(ufs.split()[1])} phases=5/5 NO_WRITE fs_clean={clean} {ufs_status}\n'


def _stamp(path):
    item = path.lstat()
    require(path.is_relative_to(trace_freebsd.BUILD) and item.st_uid==os.getuid()
            and not item.st_mode & 0o077, 'Ожидалась закрытая копия в build')
    return qcow.stamp(path)


def _check(image, work, base):
    require(os.geteuid()!=0 and work.is_relative_to(trace_freebsd.BUILD)
            and work.resolve(strict=True)==work and work.stat().st_uid==os.getuid()
            and not work.stat().st_mode & 0o077 and not any(work.iterdir()),
            'Для проверки нужен новый закрытый каталог в build')
    before = _stamp(image), _stamp(base)
    require(before[0]!=before[1], 'Копии должны быть разными')
    require(qcow.digest(base)==trace_freebsd.RECEIPT.read_text().strip(),
            'Копия загрузочной базы отличается от эталона')
    require(qcow.image_info(image,None)[0]==8<<30,'Требуется независимый образ QCOW2 на 8 ГиБ')
    qcow.image_info(base,None)
    qcow.check(image)
    qcow.check(base)
    with tempfile.TemporaryDirectory(dir=work) as path:
        _media(Path(path),base)
        require(before==(_stamp(image),_stamp(base)), 'Образ изменился до запуска проверки')
        data = _session(Path(path),image)
    require(before==(_stamp(image),_stamp(base)), 'Образ изменился во время проверки')
    outcomes, summary = _results(data)
    with (work/'fsck.txt').open('x') as out:
        print('QEMU TCG, no network, SCSI write protected, no mounts',file=out)
        out.write(summary)
        out.flush()
        os.fsync(out.fileno())
    require(all(v=='PASS' for v in outcomes.values()),'Нужна сверка. '+summary.strip().replace('\n',', '))
    return outcomes


def check(image: Path, work: Path, base: Path) -> dict[str,str]:
    """Only take verified, standalone copies. Never boot or mount the subject."""
    try:
        return _check(image.absolute(), work.absolute(), base.absolute())
    except (OSError,sp.SubprocessError) as error:
        raise RuntimeError(f'Проверка EFI и UFS2 прервана ({type(error).__name__})') from None
