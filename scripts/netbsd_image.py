"""Install NetBSD 11.1/amd64 on an empty standalone disk, entirely offline."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time

from endpoint import HOST
from firewall_os import public_key as checked_key
from netbsd_platform import DNS, NODE, npf_policy
from verified_download import fetch

# https://cdn.netbsd.org/pub/NetBSD/security/hashes/NetBSD-11.1_hashes.asc
# Verified signer 271133262BF35CB50D4F504689261E17F5EF49FF.
ISO_URL = 'https://cdn.netbsd.org/pub/NetBSD/images/11.1/NetBSD-11.1-amd64.iso'
ISO_SHA256 = 'e1c6e53c19f8f77bb5c9d25ad040c2b81fc5f1d75771e65b5eb50b1807580073'
ISO_SHA512 = ('1253d45638afe243b09718a3573597693d5c1bc086ae5618f863148dd2b2b9af'
              'df57557231fd8404e34d17612d1d3a1e4be17d2adb426dfb70e98ebf0bbfcc0c')

BOOT = 'consdev=com0,115200\nmenu=NetVM:boot -z\ndefault=1\ntimeout=1\n'
START = """#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/sh -eu /amd64/INSTALL.txt
echo NETVM_INSTALL_FAILED
/sbin/poweroff -nq
"""


def _script(lan_ip, public_key, *, node=NODE):
    key = checked_key(public_key)
    policy = npf_policy(lan_ip,node=node)
    return f"""#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /var
mkdir /var/run
test "$(uname -r)" = "11.1"
test "$(sysctl -n kern.entropy.needed)" = 0
echo NETVM_DISK
newfs -O 2 /dev/rld0a
cat >/tmp/label <<'LABEL'
type: ld
disk: ld0
label: netvm
flags:
bytes/sector: 512
sectors/track: 63
tracks/cylinder: 16
sectors/cylinder: 1008
cylinders: 16644
total sectors: 16777216
rpm: 3600
interleave: 1
trackskew: 0
cylinderskew: 0
headswitch: 0
track-to-track seek: 0
drivedata: 0
4 partitions:
 a: 16777216 0 4.2BSD 2048 16384 0
 c: 16777216 0 unused 0 0
 d: 16777216 0 unused 0 0
LABEL
disklabel -R -r ld0 /tmp/label
mount -t ffs /dev/ld0a /mnt
installboot -o console=com0,speed=115200 /dev/rld0a /usr/mdec/bootxx_ffsv2
for s in base etc kern-GENERIC modules comp; do
    echo "NETVM_SET_$s"
    tar -xpf /amd64/binary/sets/$s.tar.xz -C /mnt
done
cp /mnt/usr/mdec/boot /mnt/boot
echo 'consdev=com0,115200' >/mnt/boot.cfg
echo 'timeout=1' >>/mnt/boot.cfg
echo '/dev/ld0a / ffs rw,noatime 1 1' > /mnt/etc/fstab
(cd /mnt/dev && sh MAKEDEV all)
echo NETVM_SETUP
chroot /mnt /bin/sh -eu <<'GUEST'
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
for cmd in cc make tar awk useradd npfctl sockstat pgrep su sha256 ssh-keygen lua tcpdump; do
    command -v "$cmd"
done
test -e /stand/amd64/11.1/modules/npf_ext_normalize/npf_ext_normalize.kmod
cat >/etc/rc.conf <<'RC'
. /etc/defaults/rc.conf
rc_configured=YES
hostname={node.name}
auto_ifconfig=NO
net_interfaces="vioif0 vioif1"
defaultroute="{node.gateway}"
no_swap=YES
savecore=NO
npf=YES
sshd=YES
dhcpcd=NO
rtsol=NO
rtadvd=NO
ntpd=NO
ntpdate=NO
inetd=NO
postfix=NO
sendmail=NO
cron=NO
bthcid=NO
sdpd=NO
makemandb=NO
RC
echo 'inet {lan_ip} netmask 255.255.255.0' >/etc/ifconfig.vioif0
echo 'inet {node.address} netmask {node.network.netmask}' >/etc/ifconfig.vioif1
# A GENERIC kernel may already have assigned link-local IPv6 at attach,
# before /etc/sysctl.conf was processed. The boot filter is already closed.
cat >/etc/netvm-ipv4 <<'IPV4'
set -eu
dev=$1
state=$(ifconfig "$dev")
for addr in $(echo "$state" | awk '$1=="inet6" {{sub("/.*", "", $2); print $2}}'); do
    ifconfig "$dev" inet6 "$addr" delete
done
IPV4
for dev in vioif0 vioif1; do
    echo "!/bin/sh /etc/netvm-ipv4 $dev" >>"/etc/ifconfig.$dev"
done
echo 'nameserver {DNS}' >/etc/resolv.conf
cat >/etc/sysctl.conf <<'SYSCTL'
net.inet.ip.forwarding=0
net.inet6.ip6.forwarding=0
net.inet6.ip6.auto_linklocal=0
SYSCTL
umask 077
cat >/etc/npf.boot.conf <<'EARLY'
group default {{
    block all
}}
EARLY
cat >/etc/npf.conf <<'NPF'
{policy}NPF
chmod 600 /etc/npf.conf /etc/npf.boot.conf
echo NETVM_SSH
# Disable the distribution's empty root password, including on the console.
sed 's/^root::/root:*:/' /etc/master.passwd >/etc/master.new
pwd_mkdb -p /etc/master.new
grep -q '^root:[*]:0:' /etc/master.passwd
cat >/etc/ssh/sshd_config <<'SSH'
AddressFamily inet
ListenAddress {lan_ip}
HostKey /etc/ssh/ssh_host_ed25519_key
AllowUsers root@{HOST}
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
DisableForwarding yes
UseDNS no
X11Forwarding no
Subsystem sftp internal-sftp
SSH
mkdir -p /root/.ssh
chmod 700 /root/.ssh
echo '{key}' >/root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
host=/etc/ssh/ssh_host_ed25519_key
test ! -e "$host"
ssh-keygen -q -t ed25519 -N '' -f "$host"
/usr/sbin/sshd -t
pub=$(ssh-keygen -y -f "$host")
echo "NETVM_HOSTKEY $pub"
rndctl -S /var/db/entropy-file
GUEST
cat >/mnt/etc/rc.d/netvmverify <<'VERIFY'
#!/bin/sh
# PROVIDE: netvmverify
# REQUIRE: sshd npf
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
test "$1" = start || exit 0
set -eu
trap 'echo NETVM_CHECK_FAILED; /sbin/poweroff -q' EXIT
echo NETVM_CHECK
test "$(hostname)" = "{node.name}"
test "$(sysctl -n net.inet.ip.forwarding)" = 0
test "$(sysctl -n net.inet6.ip6.forwarding)" = 0
test "$(sysctl -n kern.entropy.needed)" = 0
for dev in vioif0 vioif1; do
    state=$(ifconfig "$dev")
    if echo "$state" | grep -qw inet6; then exit 1; fi
done
ifconfig vioif0 | grep -Fq 'inet {lan_ip}/24 '
ifconfig vioif1 | grep -Fq 'inet {node.address}/{node.network.prefixlen} '
route -n get default | grep -Fq 'gateway: {node.gateway}'
test "$(cat /etc/resolv.conf)" = 'nameserver {DNS}'
npfctl validate /etc/npf.conf
status=$(npfctl show)
echo "$status"
echo "$status" | grep -Eq '^# filtering:[[:space:]]+active'
/usr/sbin/sshd -t
for second in 1 2 3 4 5; do
    sockets=$(sockstat -4 -ln)
    if echo "$sockets" | awk '$2=="sshd" && $5=="tcp" && $6=="{lan_ip}.22" {{ ok=1 }} END {{ exit !ok }}'; then break; fi
    test "$second" -lt 5
    sleep 1
done
pub=$(ssh-keygen -y -f /etc/ssh/ssh_host_ed25519_key)
echo "NETVM_HOSTKEY $pub"
rm /etc/rc.d/netvmverify
sync
trap - EXIT
echo NETVM_CHECKED
/sbin/poweroff -q
VERIFY
chmod 700 /mnt/etc/rc.d/netvmverify
sync
umount /mnt
echo NETVM_UNMOUNTED
poweroff -nq
"""


def _media(work, iso, script):
    # Keep the original boot catalog, CD file offsets and BIOS bootloader intact.
    # Only edit a private, reverified copy. Discover the extents from Rock Ridge
    # instead of hard-coding sector numbers. A text file on the installer CD
    # holds the extra setup script and is never part of the installed system.
    target = work/'boot.iso'
    shutil.copyfile(iso,target)
    with target.open('r+b') as out:
        if hashlib.file_digest(out,'sha512').hexdigest()!=ISO_SHA512:
            raise ValueError('Не совпадает подписанная SHA-512 NetBSD 11.1')
        entries = subprocess.check_output(
            ['xorriso','-indev',target,'-find','/','-type','f','-exec','report_lba','--'],
            timeout=90,text=True,env={**os.environ,'LC_ALL':'C'})
        for name,value in (('/etc/rc',START),('/boot.cfg',BOOT),('/amd64/INSTALL.txt',script)):
            rows = re.findall(r"^File data lba:\s+0 ,\s*(\d+) ,\s*(\d+) ,\s*(\d+) , '"+re.escape(name)+"'$",
                              entries,re.MULTILINE)
            if len(rows)!=1:
                raise ValueError(f'Нет единственной записи {name} на CD NetBSD')
            start, blocks, size = map(int,rows[0])
            data = value.encode('ascii')
            if not (len(data)<=size<=blocks*2048 and start>0 and (start+blocks)*2048<=target.stat().st_size):
                raise ValueError(f'Неверный размер {name} на CD NetBSD')
            out.seek(start*2048)
            out.write(data.ljust(size,b'\n'))


def _command(kvm, *, verify=False):
    args = ['qemu-system-x86_64','-machine','q35','-accel','kvm' if kvm else 'tcg',
            '-cpu','host' if kvm else 'max','-m','1024','-nic','none','-display','none',
            '-serial','stdio','-monitor','none','-device','virtio-rng-pci','-no-reboot',
            '-drive','file=disk.qcow2,if=virtio,format=qcow2']
    if not verify:
        return args+['-boot','d','-cdrom','boot.iso']
    # Each virtual NIC has its own empty hub. No user-mode networking,
    # tap device or connection to the host LAN even during the first boot.
    for i in range(2):
        args += ['-netdev',f'hubport,id=n{i},hubid={i}','-device',f'virtio-net-pci,netdev=n{i}']
    return args+['-boot','c']


def _result(console, *, verify=False):
    lines = console.replace(b'\r',b'').splitlines()
    markers = [line for line in lines if line.startswith(b'NETVM_')]
    before = [b'NETVM_CHECK'] if verify else [b'NETVM_DISK',b'NETVM_SET_base',b'NETVM_SET_etc',
              b'NETVM_SET_kern-GENERIC',b'NETVM_SET_modules',b'NETVM_SET_comp',b'NETVM_SETUP',b'NETVM_SSH']
    end = b'NETVM_CHECKED' if verify else b'NETVM_UNMOUNTED'
    if (b'panic:' in console or b'entering state S5' not in console or len(markers)!=len(before)+2
            or markers[:-2]!=before or markers[-1]!=end or not markers[-2].startswith(b'NETVM_HOSTKEY ')):
        raise ValueError('Не подтверждены установка, проверка и штатное выключение NetBSD')
    return checked_key(markers[-2].split(b' ',1)[1].decode('ascii'))


def _session(work, *, verify=False):
    kvm = os.access('/dev/kvm',os.R_OK | os.W_OK)
    stage = 'проверка загрузки' if verify else 'установка'
    print(f'[STEP] NetBSD 11.1 {stage} без сети, {"KVM" if kvm else "TCG"}',flush=True)
    start = time.monotonic()
    report = start + 60
    end = start + (300 if verify else 1500)
    console = bytearray()
    with subprocess.Popen(_command(kvm,verify=verify),cwd=work,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as proc:
        try:
            while True:
                now = time.monotonic()
                if now>=end:
                    raise TimeoutError(f'Таймаут NetBSD, {stage}')
                if now>=report:
                    print(f'[BOOT] NetBSD {stage}, прошло {int(now-start)} с.',flush=True)
                    report = now+60
                if not select.select([proc.stdout],[],[],min(report,end)-now)[0]:
                    continue
                chunk = os.read(proc.stdout.fileno(),16384)
                if not chunk:
                    break
                console.extend(chunk)
                if len(console)>4*1024**2 or b'panic:' in console:
                    raise ValueError('Паника ядра или переполнение консоли NetBSD')
            if proc.wait(timeout=10)!=0:
                raise ValueError('Ошибка QEMU при сборке NetBSD')
            return _result(bytes(console),verify=verify)
        except (OSError,ValueError,subprocess.SubprocessError):
            for line in console.replace(b'\r',b'').splitlines()[-12:]:
                if b'key' not in line.lower() and b'password' not in line.lower():
                    print('[BOOT]',line[:180].decode('ascii','replace').encode('unicode_escape').decode())
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def build(root: Path, output: Path, lan_ip: str, public_key: str, *, node=NODE) -> str:
    """Return only the public key after installing and booting the same disk."""
    if os.geteuid()==0:
        raise ValueError('Сборка NetBSD требует обычного пользователя')
    if os.path.lexists(output):
        raise FileExistsError(output)
    script = _script(lan_ip,public_key,node=node)
    iso = fetch(root,ISO_URL,ISO_SHA256)
    with tempfile.TemporaryDirectory(prefix='.netbsd-',dir=output.parent) as temp:
        work = Path(temp)
        _media(work,iso,script)
        disk = work/'disk.qcow2'
        subprocess.run(['qemu-img','create','-q','-f','qcow2',disk,'8G'],check=True,timeout=30)
        disk.chmod(0o600)
        host = _session(work)
        if host==checked_key(public_key) or _session(work,verify=True)!=host:
            raise ValueError('Ключ SSH NetBSD не совпадает с ключом установки или совпал с ключом администратора')
        subprocess.run(['qemu-img','check','-f','qcow2',disk],check=True,timeout=180)
        info = json.loads(subprocess.check_output(
            ['qemu-img','info','-f','qcow2','--output=json',disk],timeout=30))
        if (info.get('format')!='qcow2' or info.get('virtual-size')!=8*1024**3 or
                'backing-filename' in info or info.get('snapshots') or info.get('encrypted')
                or info.get('format-specific',{}).get('data',{}).get('data-file')):
            raise ValueError('Ожидался отдельный диск NetBSD 8 ГиБ')
        os.link(disk,output)
        return host
