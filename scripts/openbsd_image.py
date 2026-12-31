"""Install a personalized OpenBSD 8.0/amd64 image in a disposable, offline QEMU."""
import base64
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time


ISO_SHA256 = 'bc85d747c6ee4354d14fbfeee38087500386a2e9d86fa7b5ab13d840d902aa33'

# The release CD has no detached signature for its own contents. Trust only
# the pinned, complete ISO. Never answer yes to a failed checksum/signature.
ANSWERS = """System hostname = {hostname}
Password for root account = *************
Start sshd = yes
Do you expect to run the X Window System = no
Change the default console to com0 = yes
Which speed should com0 use = 9600
Setup a user = no
Allow root ssh login = prohibit-password
What timezone are you in = UTC
Which disk is the root disk = sd0
Use (W)hole disk MBR = whole
Location of sets = cd0
Pathname to the sets = 8.0/amd64
Set name(s) = -all bsd bsd.rd base80.tgz comp80.tgz done
Directory does not contain SHA256.sig. Continue without verification = yes
Location of sets = done
"""


def _key(value):
    # Strip the comment before placing an administrator key in the guest script.
    fields = value.removesuffix('\n').split(maxsplit=2)
    if ('\n' in value.removesuffix('\n') or '\r' in value or len(fields) < 2 or
            fields[0] != 'ssh-ed25519' or not re.fullmatch('[A-Za-z0-9+/]{68}', fields[1])):
        raise ValueError('Ожидался один открытый ключ SSH Ed25519')
    raw = base64.b64decode(fields[1], validate=True)
    if not raw.startswith(b'\0\0\0\x0bssh-ed25519\0\0\0\x20'):
        raise ValueError('Некорректный открытый ключ Ed25519')
    return ' '.join(fields[:2])


def _script(lan_ip, public_key, *, parallel=False, node=None):
    network = IPv4Network('10.137.0.0/24')
    if (type(lan_ip) is not str or IPv4Address(lan_ip) not in network or
            lan_ip in ('10.137.0.2', str(network.network_address), str(network.broadcast_address))):
        raise ValueError('Недопустимый адрес LAN для OpenBSD')
    key = _key(public_key)
    if type(parallel) is not bool:
        raise ValueError('Ожидался логический параметр parallel')
    if node is not None and not parallel:
        raise ValueError('Для основного шлюза нельзя передавать дополнительный узел')
    if parallel:
        from gateway_nodes import ADDITIONAL
        if node is None:
            node, = (n for n in ADDITIONAL if n.name=='sys-openbsd')
        if node not in ADDITIONAL or node.system!='openbsd':
            raise ValueError('Проверьте выбранный узел OpenBSD')
        hostname, wan = node.name, node.address
        netmask, gateway = str(node.network.netmask), node.gateway
        forwarding, permit_open = 'no', 'none'
        # Block peers before the general HTTPS allowance. The router is still
        # the next hop for external traffic, never its IP destination.
        wan_rule = ('block out quick on vio1 inet from any to 10.137.1.0/24\n'
                    f'block out quick on vio1 inet from any to {node.network}')
    else:
        hostname, wan = 'sys-firewall', '10.137.1.2'
        netmask, gateway = '255.255.255.0', '10.137.1.1'
        forwarding, permit_open = 'local', '10.137.1.1:22'
        wan_rule = f'pass out on vio1 inet proto tcp from {wan} to 10.137.1.1 port 22'
    # Call the same second-stage installer as autoinstall(8), using its local
    # response file and success marker. Only our outer shell requests reboot.
    return f"""set -eu
umount /mnt2
cat >/tmp/netvm.conf <<'ANSWERS'
{ANSWERS.format(hostname=hostname)}ANSWERS
/install -af /tmp/netvm.conf </dev/null
test -f /tmp/ai/ai.done
test -s /mnt/bsd
echo NETVM_INSTALLED
chroot /mnt /bin/sh -eu <<'GUEST'
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
stage=tools
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "Setup failed at $stage (rc=$rc)"; fi' EXIT
for cmd in cc make dig tcpdump pkg_add; do
    command -v "$cmd" >/dev/null || {{ echo "Missing tool $cmd"; exit 1; }}
done
grep -Eq '^root:.*:/bin/(k)?sh$' /etc/passwd
echo NETVM_TOOLS
stage=fstab
awk '$3 != "swap"' /etc/fstab >/etc/fstab.netvm
awk '$2=="/" && $3=="ffs" {{root++}} $3=="swap" {{bad=1}} END {{exit (root!=1 || bad)}}' /etc/fstab.netvm
mv /etc/fstab.netvm /etc/fstab
stage=network
echo {hostname} >/etc/myname
echo 'inet {lan_ip} 255.255.255.0' >/etc/hostname.vio0
echo 'inet {wan} {netmask}' >/etc/hostname.vio1
chmod 640 /etc/hostname.vio0 /etc/hostname.vio1
echo {gateway} >/etc/mygate
echo 'nameserver 9.9.9.9' >/etc/resolv.conf
echo 'https://cdn.openbsd.org/pub/OpenBSD' >/etc/installurl
echo 'set tty com0' >/etc/boot.conf
cat >/etc/sysctl.conf <<'SYSCTL'
net.inet.ip.forwarding=0
net.inet6.ip6.forwarding=0
SYSCTL
cat >/etc/rc.conf.local <<'SERVICES'
sshd_flags=""
smtpd_flags=NO
ntpd_flags=NO
sndiod_flags=NO
resolvd_flags=NO
slaacd_flags=NO
dhcpleased_flags=NO
SERVICES
# No automatic firmware download or patch check on first boot.
rm -f /etc/rc.firsttime
cat >/etc/pf.conf <<'PF'
set block-policy drop
set reassemble yes
set skip on lo0
match inet all scrub (random-id)
match inet proto tcp all scrub (random-id reassemble tcp)
block all
pass in on vio0 inet proto tcp from 10.137.0.2 to {lan_ip} port 22
pass in on vio0 inet proto icmp from 10.137.0.2 to {lan_ip} icmp-type echoreq
{wan_rule}
pass out on vio1 inet proto {{ tcp udp }} from {wan} to 9.9.9.9 port 53
pass out on vio1 inet proto tcp from {wan} to any port 443
PF
stage=sshd
cat >/etc/ssh/sshd_config <<'SSHD'
ListenAddress {lan_ip}
HostKey /etc/ssh/ssh_host_ed25519_key
AllowUsers root@10.137.0.2
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowAgentForwarding no
AllowStreamLocalForwarding no
AllowTcpForwarding {forwarding}
PermitOpen {permit_open}
X11Forwarding no
Subsystem sftp internal-sftp
SSHD
umask 077
mkdir -p /root/.ssh
chmod 700 /root/.ssh
echo '{key}' >/root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
hostkey=/etc/ssh/ssh_host_ed25519_key
stage=host-identity
test ! -e "$hostkey"
ssh-keygen -q -t ed25519 -N '' -f "$hostkey"
stage=sshd-validation
/usr/sbin/sshd -t
config=$(/usr/sbin/sshd -T)
# OpenBSD 8.0 prints mixed-case option names in sshd -T.
echo "$config" | grep -Eiq '^permitrootlogin (without-password|prohibit-password)$'
for setting in 'PubkeyAuthentication yes' 'KbdInteractiveAuthentication no' 'PasswordAuthentication no' \
               'AuthenticationMethods publickey' 'AllowTcpForwarding {forwarding}' 'PermitOpen {permit_open}'; do
    stage=$setting
    echo "$config" | grep -Fiqx "$setting"
done
stage=guest-files
test -s /etc/pf.conf
test "$(cat /etc/resolv.conf)" = 'nameserver 9.9.9.9'
test "$(cat /etc/installurl)" = 'https://cdn.openbsd.org/pub/OpenBSD'
pub=$(ssh-keygen -y -f "$hostkey")
echo "NETVM_HOSTKEY $pub"
GUEST
sync
umount -a
echo NETVM_UNMOUNTED
reboot
"""


# The installation kernel has used sd0b. Do not relabel an in-use disk or
# force a swap detach there. Start the same offline ramdisk with a fresh kernel.
RELABEL = """set -eu
if [ ! -c /dev/rsd0c ]; then (cd /dev && sh MAKEDEV sd0); fi
sync
umount -a
# OpenBSD also enables the boot disk's b partition independently of fstab.
# Edit only the new, unmounted guest disk. Verify the rest including its DUID.
before=$(disklabel sd0)
echo "$before" | grep -Eq '^duid: [0-9a-f]{16}$'
test "$(echo "$before" | grep -c '^  b:')" = 1
echo "$before" | grep -Eq '^  b: +[1-9][0-9]* +[1-9][0-9]* +swap *$'
expected=$(echo "$before" | sed '/^  b:/d')
disklabel -E sd0 <<'END'
d b
w
q
END
after=$(disklabel sd0)
test "$after" = "$expected"
sync
echo NETVM_NO_SWAP
reboot
"""


def _command(kvm):
    return ['qemu-system-x86_64', '-accel', 'kvm' if kvm else 'tcg', '-m', '1024',
            '-nic', 'none', '-device', 'virtio-rng-pci', '-display', 'none',
            '-monitor', 'none', '-serial', 'stdio', '-no-reboot', '-boot', 'd',
            '-drive', 'file=disk.qcow2,if=virtio,format=qcow2',
            '-drive', 'file=boot.iso,if=ide,index=2,media=cdrom,format=raw,readonly=on']


def _result(console, *, relabel=False):
    lines = console.replace(b'\r', b'').splitlines()
    markers = [line for line in lines if line.startswith(b'NETVM_')]
    if b'panic:' in console or not any(re.fullmatch(rb'syncing disks\.\.\.( \d+)* done', line) for line in lines):
        raise ValueError('Не подтверждено штатное завершение OpenBSD')
    if relabel:
        if markers != [b'NETVM_NO_SWAP']:
            raise ValueError('Не подтверждено отключение swap OpenBSD')
        return
    if (len(markers) != 4 or markers[:2] != [b'NETVM_INSTALLED', b'NETVM_TOOLS'] or
            not markers[2].startswith(b'NETVM_HOSTKEY ') or markers[3:] != [b'NETVM_UNMOUNTED']):
        raise ValueError('Не подтверждены установка, ключ SSH или штатное завершение OpenBSD')
    return _key(markers[2][len(b'NETVM_HOSTKEY '):].decode('ascii'))


def _install(work):
    host = _session(work)
    _session(work,relabel=True)
    return host


def _session(work, *, relabel=False):
    kvm = os.access('/dev/kvm', os.R_OK | os.W_OK)
    print('[STEP] OpenBSD 8.0 в QEMU без сети,', 'KVM' if kvm else 'TCG', flush=True)
    stages = [
        (b'(S)hell? ', b's\r', 'вход в установщик'),
        (b'\n# ', b'mount -t cd9660 /dev/cd0a /mnt2 && cp /mnt2/netvm /tmp/n && sh /tmp/n; echo NETVM_ERROR_$?\r',
         'установка с локального CD'),
        (b'NETVM_INSTALLED', None, 'подготовка SSH и сетевых настроек'),
        (b'NETVM_UNMOUNTED', None, 'завершение сборки'),
    ]
    if relabel:
        stages[1:] = [(b'\n# ',b'mount -t cd9660 /dev/cd0a /mnt2 && cp /mnt2/relabel /tmp/r && '
                       b'umount /mnt2 && sh /tmp/r; echo NETVM_ERROR_$?\r','проверка разметки без активного swap'),
                      (b'NETVM_NO_SWAP',None,'раздел swap снят, остальная разметка сохранена')]
    console = bytearray()
    start = time.monotonic()
    report = start + 60
    with subprocess.Popen(_command(kvm), cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc:
        try:
            while True:
                now = time.monotonic()
                limit = 180 if len(stages) > 2 else 1200
                if now >= start + limit:
                    raise TimeoutError('Таймаут установки OpenBSD')
                if now >= report:
                    print(f'[BOOT] Установка OpenBSD продолжается, прошло {int(now-start)} с.', flush=True)
                    report = now + 60
                if not select.select([proc.stdout], [], [], min(report, start + limit) - now)[0]:
                    continue
                chunk = os.read(proc.stdout.fileno(), 16384)
                if not chunk:
                    break
                console.extend(chunk)
                if len(console) > 4 * 1024**2:
                    raise ValueError('Переполнение журнала установки OpenBSD')
                if b'panic:' in console:
                    # The serial port may deliver the panic prefix on its own.
                    end = time.monotonic()+2
                    while b'\n' not in console.split(b'panic:',1)[1] and time.monotonic()<end:
                        if not select.select([proc.stdout],[],[],0.2)[0]:
                            continue
                        tail = os.read(proc.stdout.fileno(),1024)
                        if not tail or len(console)>4*1024**2:
                            break
                        console.extend(tail)
                    raise ValueError('Паника ядра установщика OpenBSD')
                if re.search(rb'\nNETVM_ERROR_\d+', console):
                    raise ValueError('Установщик OpenBSD завершился с ошибкой')
                while stages and stages[0][0] in console:
                    _, answer, label = stages.pop(0)
                    print('[BOOT] OpenBSD', label, flush=True)
                    if answer:
                        proc.stdin.write(answer)
                        proc.stdin.flush()
            if proc.wait(timeout=10) != 0 or stages:
                raise ValueError('QEMU не подтвердила завершение установки OpenBSD')
            return _result(bytes(console),relabel=relabel)
        except (OSError, ValueError, subprocess.SubprocessError):
            for line in console.replace(b'\r', b'').splitlines()[-12:]:
                if b'key' not in line.lower() and b'password' not in line.lower():
                    print('[BOOT]', line[:180].decode('ascii', 'replace').encode('unicode_escape').decode())
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def build(iso: Path, output: Path, lan_ip: str, public_key: str, *, parallel=False, node=None) -> str:
    """Publish a new standalone 8 GiB QCOW2 and return its public Ed25519 host key."""
    if os.geteuid() == 0:
        raise ValueError('Сборка OpenBSD требует запуска без root')
    if os.path.lexists(output):
        raise FileExistsError(output)
    if not iso.is_file() or iso.is_symlink():
        raise ValueError('Ожидался обычный файл install80.iso')
    script = _script(lan_ip, public_key, parallel=parallel,node=node)
    with tempfile.TemporaryDirectory(prefix='.openbsd-', dir=output.parent) as tmp:
        work = Path(tmp)
        # Pin the private copy actually read by xorriso, even if the cache changes.
        source = work/'source.iso'
        shutil.copyfile(iso, source)
        with source.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != ISO_SHA256:
                raise ValueError('Не совпадает SHA-256 install80.iso')
        (work/'boot.conf').write_text('set tty com0\nboot /8.0/amd64/bsd.rd\n')
        (work/'netvm').write_text(script)
        (work/'relabel').write_text(RELABEL)
        # cdbr uses ISO-9660 names, not Rock Ridge. Keep the dot in "8.0".
        subprocess.run(['xorriso', '-indev', 'source.iso', '-outdev', 'boot.iso',
                        '-compliance', 'allow_dir_id_ext', '-boot_image', 'any', 'replay',
                        '-map', 'boot.conf', '/etc/boot.conf', '-map', 'netvm', '/netvm',
                        '-map', 'relabel', '/relabel'],
                       cwd=work, check=True, timeout=300)
        source.unlink()
        disk = work/'disk.qcow2'
        subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', disk, '8G'], check=True, timeout=30)
        disk.chmod(0o600)
        hostkey = _install(work)
        subprocess.run(['qemu-img', 'check', '-f', 'qcow2', disk], check=True, timeout=180)
        info = json.loads(subprocess.check_output(
            ['qemu-img', 'info', '-f', 'qcow2', '--output=json', disk], timeout=30))
        if (info.get('format') != 'qcow2' or info.get('virtual-size') != 8 * 1024**3 or
                'backing-filename' in info):
            raise ValueError('Неверный формат или размер диска OpenBSD')
        os.link(disk, output)
        return hostkey
