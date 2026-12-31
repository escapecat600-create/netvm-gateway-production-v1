"""Local OpenBSD builder tests. No VM, network, guest images or privileges."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import openbsd_image as image


def key(n):
    raw = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes([n])*32
    return 'ssh-ed25519 ' + base64.b64encode(raw).decode()


LAN = '10.137.0.49'
ADMIN = key(1)
HOST = key(2)
SUCCESS = (f'NETVM_INSTALLED\r\r\nNETVM_TOOLS\r\r\nNETVM_HOSTKEY {HOST} root@sys-firewall\r\r\n'
           'NETVM_UNMOUNTED\r\r\nsyncing disks... done\r\n').encode()
SWAP_DONE = b'NETVM_NO_SWAP\r\r\nsyncing disks... done\r\n'


class OpenBSDImage(unittest.TestCase):
    def check_shell(self, body):
        for script in (body, body.split("<<'GUEST'\n")[1].split('\nGUEST\n')[0]):
            subprocess.run(['/bin/sh', '-n'], input=script, text=True, check=True, timeout=3)

    def test_guest_script(self):
        body = image._script(LAN, ADMIN + " user'; touch /oops\n")
        self.check_shell(body)
        self.assertEqual(body, image._script(LAN, ADMIN, parallel=False))
        self.assertNotIn('/oops', body)
        self.assertNotIn('3proxy', body)
        self.assertNotIn('pfctl', body)
        for line in ('Location of sets = cd0', 'base80.tgz comp80.tgz', '/tmp/ai/ai.done',
                     '''awk '$3 != "swap"' /etc/fstab''', 'mv /etc/fstab.netvm /etc/fstab',
                     'Password for root account = *************', 'set tty com0', 'sys-firewall',
                     f'{LAN} 255.255.255.0', '10.137.1.2 255.255.255.0', '10.137.1.1 >/etc/mygate',
                     'chmod 640 /etc/hostname.vio0 /etc/hostname.vio1', 'nameserver 9.9.9.9',
                     'net.inet.ip.forwarding=0', 'net.inet6.ip6.forwarding=0',
                     'https://cdn.openbsd.org/pub/OpenBSD', 'set reassemble yes',
                     'match inet all scrub (random-id)', 'match inet proto tcp all scrub (random-id reassemble tcp)',
                     'block all', 'pass in on vio0', 'from 10.137.1.2 to 10.137.1.1 port 22',
                     'to 9.9.9.9 port 53', 'to any port 443', f'ListenAddress {LAN}',
                     'PermitOpen 10.137.1.1:22', 'AllowTcpForwarding local', 'AllowUsers root@10.137.0.2',
                     'PermitRootLogin prohibit-password', 'PasswordAuthentication no',
                     'KbdInteractiveAuthentication no', 'AuthenticationMethods publickey',
                     ADMIN, '/usr/sbin/sshd -t', 'umount -a'):
            self.assertIn(line, body)

    def test_parallel_guest_isolated_on_separate_wan(self):
        ip = '10.137.0.77'
        body = image._script(ip, ADMIN, parallel=True)
        self.check_shell(body)
        for line in ('System hostname = sys-openbsd', 'echo sys-openbsd >/etc/myname',
                     f"echo 'inet {ip} 255.255.255.0' >/etc/hostname.vio0",
                     "echo 'inet 10.137.2.2 255.255.255.252' >/etc/hostname.vio1",
                     'echo 10.137.2.1 >/etc/mygate', 'nameserver 9.9.9.9', f'ListenAddress {ip}',
                     'AllowUsers root@10.137.0.2', 'AllowTcpForwarding no', 'PermitOpen none',
                     'AllowStreamLocalForwarding no', 'AllowAgentForwarding no'):
            self.assertIn(line, body)
        for unused in ('sys-firewall', '10.137.1.2', '10.137.1.1', '10.137.1.3', 'AllowTcpForwarding local'):
            self.assertNotIn(unused, body)
        pf = body.split("<<'PF'\n")[1].split('\nPF\n')[0]
        self.assertEqual([line for line in pf.splitlines() if line.startswith(('block ', 'pass '))], [
            'block all',
            f'pass in on vio0 inet proto tcp from 10.137.0.2 to {ip} port 22',
            f'pass in on vio0 inet proto icmp from 10.137.0.2 to {ip} icmp-type echoreq',
            'block out quick on vio1 inet from any to 10.137.1.0/24',
            'block out quick on vio1 inet from any to 10.137.2.0/30',
            'pass out on vio1 inet proto { tcp udp } from 10.137.2.2 to 9.9.9.9 port 53',
            'pass out on vio1 inet proto tcp from 10.137.2.2 to any port 443',
        ])

    def test_only_automatic_swap_partition_removed(self):
        self.assertNotIn('disklabel -E',image._script(LAN, ADMIN))
        check = image.RELABEL.split('\numount -a\n')[1].split('\nreboot')[0]
        check = check.replace('\nsync\n','\n')
        self.assertIn("disklabel -E sd0 <<'END'\nd b\nw\nq\nEND", check)
        mock = """edited=no
mock_disklabel() {
    case "$*" in
        'sd0') if [ "$edited" = no ]; then echo "$original"; else echo "$final"; fi ;;
        '-E sd0') echo edit; edited=yes; return "$status" ;;
        *) return 1 ;;
    esac
}
"""
        check = check.replace('disklabel ', 'mock_disklabel ')
        swap = '  b:           524288          2227872    swap      \n'
        prefix = 'duid: 0123456789abcdef\n  a: 2227808 64 4.2BSD\n'
        other = '  c: 16777216 0 unused'
        before, after = prefix + swap + other, prefix + other
        for original, final, rc, may_edit, success in (
                (before, after, 0, True, True), (before, after, 1, True, False),
                (after, after, 0, False, False), (before.replace('swap', '4.2BSD'), after, 0, False, False),
                (before + '\n' + swap, after, 0, False, False), (before, before, 0, True, False),
                (before, after.replace('abcdef', 'abcdee'), 0, True, False),
                (before, after.replace('2227808', '2227807'), 0, True, False)):
            result = subprocess.run(['/bin/sh', '-eu'], input=mock+check, text=True, timeout=3,
                                    env=dict(original=original, final=final, status=str(rc)), capture_output=True)
            self.assertEqual('edit' in result.stdout, may_edit)
            self.assertEqual(result.returncode == 0, success)
            self.assertEqual('NETVM_NO_SWAP' in result.stdout, success)

    def test_reject_unsafe_inputs(self):
        with self.assertRaises(ValueError):
            image._script(LAN, ADMIN, parallel='false')
        with self.assertRaises(TypeError):
            image._script(LAN, ADMIN, True)
        with self.assertRaises(TypeError):
            image.build(None, None, LAN, ADMIN, True)
        for ip in ('10.137.0.0', '10.137.0.2', '10.137.0.255', '10.137.1.1', LAN + '\ncmd', None):
            with self.assertRaises(ValueError):
                image._script(ip, ADMIN)
        for public in ('not a public key', 'ssh-ed25519 ' + 'A'*68, ADMIN + '\n' + HOST,
                       'command="x" ' + ADMIN, ADMIN + '\rcommand'):
            with self.assertRaises(ValueError):
                image._script(LAN, public)

    def test_sshd_effective_policy(self):
        for parallel, forwarding, permit in [(False, 'local', '10.137.1.1:22'), (True, 'no', 'none')]:
            with self.subTest(parallel=parallel):
                self.check_sshd(parallel, forwarding, permit)

    def check_sshd(self, parallel, forwarding, permit):
        body = image._script(LAN, ADMIN, parallel=parallel)
        check = body.split('stage=sshd-validation\n')[1].split('stage=guest-files')[0]
        self.assertIn('config=$(/usr/sbin/sshd -T)', check)
        check = check.replace('/usr/sbin/sshd', 'mock_sshd')
        # OpenBSD 8.0 prints option names in mixed case in sshd -T.
        config = ('PermitRootLogin prohibit-password\nPubkeyAuthentication yes\nPasswordAuthentication no\n'
                  f'KbdInteractiveAuthentication no\nAllowTcpForwarding {forwarding}\nAuthenticationMethods publickey\n'
                  f'PermitOpen {permit}\n')
        for text, rc, success in ((config, 0, True), (config.lower(), 0, True), (config, 1, False),
                                  (config.replace('Authentication no', 'Authentication yes'), 0, False),
                                  (config.replace(f'AllowTcpForwarding {forwarding}', 'AllowTcpForwarding yes'), 0, False),
                                  (config.replace(f'PermitOpen {permit}', 'PermitOpen any'), 0, False)):
            mock = ('mock_sshd() { if [ "$1" = -T ]; then cat <<\'END\'\n' +
                    text + 'END\nreturn ' + str(rc) + '\nfi; }\n')
            result = subprocess.run(['/bin/sh', '-eu'], input=mock+check, text=True, timeout=3)
            self.assertEqual(result.returncode == 0, success)

    def test_qemu_offline(self):
        for kvm in (True, False):
            cmd = image._command(kvm)
            self.assertEqual(cmd[cmd.index('-accel')+1], 'kvm' if kvm else 'tcg')
            self.assertEqual(cmd[cmd.index('-nic')+1], 'none')
            self.assertNotIn('-netdev', cmd)
            self.assertNotIn('-net', cmd)
            self.assertIn('-no-reboot', cmd)
            self.assertIn('file=disk.qcow2,if=virtio,format=qcow2', cmd)
            self.assertIn('file=boot.iso,if=ide,index=2,media=cdrom,format=raw,readonly=on', cmd)

    def test_only_complete_ordered_install_returns_key(self):
        self.assertEqual(image._result(SUCCESS), HOST)
        for line in SUCCESS.splitlines():
            if line:
                with self.assertRaises(ValueError):
                    image._result(SUCCESS.replace(line, b''))
        for bad in (SUCCESS + SUCCESS, SUCCESS + b'NETVM_ERROR_1\n',
                    SUCCESS.replace(HOST.encode(), b'bad-key'), SUCCESS.replace(b' done', b' failed')):
            with self.assertRaises(ValueError):
                image._result(bad)

    def test_serial_without_qemu(self):
        code = ("import sys\n"
                "print('(S)hell? ', end='', flush=True)\n"
                "assert sys.stdin.buffer.read(2)==b's\\r'\n"
                "print('\\n# ', end='', flush=True)\n"
                "assert sys.stdin.buffer.read(5)==b'mount'\n"
                "print()\n"
                "sys.stdout.flush()\n")
        for data in (SUCCESS, b'NETVM_ERROR_1\n', b'panic: simulated\n', b''):
            cmd = [sys.executable, '-I', '-B', '-c', code + f'sys.stdout.buffer.write({data!r})']
            finish = [sys.executable,'-I','-B','-c',code+f'sys.stdout.buffer.write({SWAP_DONE!r})']
            with patch.object(image, '_command', side_effect=[cmd,finish]):
                if data == SUCCESS:
                    self.assertEqual(image._install(Path.cwd()), HOST)
                else:
                    with self.assertRaises(ValueError):
                        image._install(Path.cwd())

    def test_requires_two_independently_clean_boots(self):
        image._result(SWAP_DONE,relabel=True)
        for data in (b'', SUCCESS, SWAP_DONE+SWAP_DONE, SWAP_DONE+b'panic: simulated\n',
                     SWAP_DONE.replace(b' done',b' failed')):
            with self.assertRaises(ValueError):
                image._result(data,relabel=True)
        with patch.object(image,'_session',side_effect=[HOST,ValueError('bad swap')]) as run:
            with self.assertRaisesRegex(ValueError,'bad swap'):
                image._install(Path.cwd())
            run.assert_called_with(Path.cwd(),relabel=True)

    def test_publication_requires_iso_success_and_standalone_disk(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        iso, output = root/'source.iso', root/'target.qcow2'
        iso.write_bytes(b'local sample')
        self.enterContext(patch.object(image.os, 'geteuid', return_value=1000))
        install = self.enterContext(patch.object(image, '_install', return_value=HOST))
        def fake(cmd, **kwargs):
            if cmd[:2] == ['qemu-img', 'create']:
                self.assertEqual(cmd[-1], '8G')
                cmd[-2].write_bytes(b'new')
        run = self.enterContext(patch.object(image.subprocess, 'run', side_effect=fake))
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            image.build(iso, output, LAN, ADMIN)
        run.assert_not_called()
        self.enterContext(patch.object(image, 'ISO_SHA256', hashlib.sha256(iso.read_bytes()).hexdigest()))
        inspect = self.enterContext(patch.object(image.subprocess, 'check_output'))
        options = {'format':'qcow2', 'virtual-size':8*1024**3}
        for change in ({'backing-filename':'other'}, {'virtual-size':0}, {'format':'raw'}):
            inspect.return_value = json.dumps({**options, **change})
            with self.assertRaises(ValueError):
                image.build(iso, output, LAN, ADMIN)
            self.assertFalse(output.exists())
        inspect.return_value = json.dumps(options)
        install.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            image.build(iso, output, LAN, ADMIN)
        self.assertFalse(output.exists())
        install.side_effect = None
        self.assertEqual(image.build(iso, output, LAN, ADMIN), HOST)
        self.assertEqual(output.read_bytes(), b'new')
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            image.build(iso, output, LAN, ADMIN)
        secondary = root/'secondary.qcow2'
        def verify_secondary(work):
            self.assertEqual((work/'netvm').read_text(), image._script(LAN, ADMIN, parallel=True))
            return HOST
        install.side_effect = verify_secondary
        self.assertEqual(image.build(iso, secondary, LAN, ADMIN, parallel=True), HOST)
        self.assertEqual(set(root.iterdir()), {iso, output, secondary})
