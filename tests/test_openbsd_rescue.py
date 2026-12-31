"""Simulate bsd.rd tools on synthetic labels. No VM disks or privileges required."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import openbsd_rescue as rescue
from test_openbsd_image import HOST

PROFILE = dict(ip='10.137.0.77',port=4001)
MARKER = 'a4'*32
SCRATCH = '  c: 32768 0 unused'
LABEL = '''16 partitions:
#                size           offset  fstype [fsize bsize   cpg]
  a:          2227808               64  4.2BSD   2048 16384 12958
  c:         16777216                0  unused
  d:           524288          2227872  4.2BSD   2048 16384 12958
  i:           524288          2752160   MSDOS
  k:           524288          3276448  4.2BSD   2048 16384 12958'''
MOCK = r"""
mount() {
    if [ "$#" = 0 ]; then
        echo "$mounts"
    else
        echo "mount $*" >>calls
        if test "$failure" = usr && test "$6" = mnt/usr; then return 1; fi
    fi
}
disklabel() {
    if test "$1" = sd1; then echo "$scratch"; return 0; fi
    test "$1" = sd0
    echo "$label"
}
dd() {
    test "$*" = "if=/dev/rsd1c bs=512 count=1" || return 1
    echo "$marker"
}
newfs() { echo "newfs $*" >>calls; test "$failure" != newfs; }
mknod() { echo "mknod $*" >>calls; test "$failure" != mknod; }
fsck_ffs() {
    echo "$*" >>calls
    if test "$*" = "$failure"; then return 8; fi
    if test "$1" = -fn; then
        for n in 1 2 3 4 5; do
            if test "$n" != "$skip"; then echo "** Phase $n - Check"; fi
        done
        echo "$extra"
    fi
}
sync() { :; }
chroot() {
    case "$2" in
        /usr/bin/id)
            if test "$4" = root || test "$failure" = proxy-root; then echo 0; else echo 900; fi ;;
        /usr/sbin/sshd) test "$failure" != sshd ;;
        *) return 1 ;;
    esac
}
umount() { echo "umount $*" >>calls; }
reboot() { echo reboot >>calls; }
"""


class Ramdisk(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        etc = self.folder/'mnt/etc'
        (etc/'ssh').mkdir(parents=True)
        (etc/'rc.d').mkdir()
        service = etc/'rc.d/netvmproxy'
        service.write_text('# Managed by NetVM.\n')
        service.chmod(0o755)
        self.pub = etc/'ssh/ssh_host_ed25519_key.pub'
        self.pub.write_text(HOST+' root@sys-openbsd\n')
        self.nic = etc/'hostname.vio0'
        self.nic.write_text('inet 10.137.0.77 255.255.255.0\n')

    def check_script(self,expected,**opts):
        body = rescue._script(PROFILE,HOST,MARKER)
        body = ('set -eu\n'+MOCK+'command -v fsck_ffs'+body.split('command -v fsck_ffs',1)[1])
        body = body.replace('test -c /dev/rsd0"$part"',':').replace('/tmp/check','./check').replace('/mnt','mnt')
        env = dict(label=LABEL,mounts='/dev/rd0a on / type ffs',failure='',skip='',extra='',
                   scratch=SCRATCH,marker=MARKER)
        calls = self.folder/'calls'
        calls.write_text('')
        run = subprocess.run(['/bin/sh','-eu'],input=body,capture_output=True,text=True,cwd=self.folder,
                             timeout=5,env={**env,**opts})
        self.console=run.stdout
        self.assertEqual(run.returncode==0,expected,run.stdout+run.stderr)
        return calls.read_text().splitlines()

    def test_only_unmounted_ffs_repaired_then_verified(self):
        self.assertEqual(self.check_script(True),
                         [f'{flag} /dev/rsd0{p}' for flag in ('-fy','-fn') for p in 'adk']+
                         ['mount -t ffs -o ro,nodev,nosuid,noexec /dev/sd0a mnt','umount mnt','reboot'])

    def test_healthy_filesystem_does_not_imply_healthy_programs(self):
        root=self.folder/'mnt'
        (root/'dev').mkdir()
        (root/'etc/fstab').write_text('123456789abcdef0.d /usr ffs rw,nodev 1 2\n')
        (root/'usr/local/sbin').mkdir(parents=True)
        (root/'usr/local/etc').mkdir()
        (root/'usr/local/etc/3proxy.cfg').write_text('daemon\n')
        calls=self.check_script(True)
        self.assertIn('mount -t ffs -o ro,nodev,nosuid /dev/sd0d mnt/usr',calls)
        self.assertIn('umount mnt/usr',calls)
        self.assertNotIn('GUEST_PROGRAMS_OK',self.console)
        proxy=root/'usr/local/sbin/3proxy'
        proxy.write_text('placeholder')
        proxy.chmod(0o755)
        self.check_script(True,failure='sshd')
        self.assertNotIn('GUEST_PROGRAMS_OK',self.console)
        calls=self.check_script(True)
        self.assertIn('GUEST_PROGRAMS_OK',self.console)
        self.assertEqual(calls[7:15],[
            'newfs -q /dev/rsd1c','mount -t ffs -o nosuid,noexec /dev/sd1c mnt/dev',
            'mknod mnt/dev/null c 2 2','umount mnt/dev',
            'mount -t ffs -o ro,nosuid,noexec /dev/sd1c mnt/dev',
            'mount -t ffs -o ro,nodev,nosuid /dev/sd0d mnt/usr','umount mnt/usr','umount mnt/dev'])
        for failure in ('newfs','mknod'):
            self.check_script(False,failure=failure)
            self.assertNotIn('GUEST_PROGRAMS_OK',self.console)
        self.assertEqual(self.check_script(True,failure='usr')[-3:],
                         ['umount mnt/dev','umount mnt','reboot'])
        self.assertNotIn('GUEST_PROGRAMS_OK',self.console)
        (root/'dev').rmdir()
        (root/'dev').symlink_to(root/'usr')
        self.assertFalse(any(row.startswith('newfs') for row in self.check_script(True)))
        self.assertNotIn('GUEST_PROGRAMS_OK',self.console)
        (root/'dev').unlink()
        (root/'dev').mkdir()
        (root/'etc/fstab').write_text('123456789abcdef0.i /usr ffs rw 1 2\n')
        self.assertFalse(any('mnt/usr' in row for row in self.check_script(True)))
        self.assertNotIn('GUEST_PROGRAMS_OK',self.console)

    def test_bad_inventory_stops_before_writes(self):
        for opts in (dict(mounts='/dev/sd0d on /var type ffs'),dict(label=LABEL.replace('a:','c:')),
                     dict(mounts='/dev/sd1c on /mnt type ffs'),dict(marker='f'*64),
                     dict(scratch=''),dict(scratch=SCRATCH.replace('32768','32769')),
                     dict(scratch=SCRATCH+'\n  d: 2048 64 4.2BSD'),dict(scratch=LABEL),
                     dict(label=LABEL.replace('a:','a;:')),dict(label=LABEL.replace('a:','d:')),
                     dict(label=LABEL.replace('2227808','0')),dict(label=''),dict(label=LABEL.replace('4.2BSD','swap'))):
            with self.subTest(opts=opts):
                self.assertEqual(self.check_script(False,**opts),[])

    def test_unresolved_checks_stop_before_mount(self):
        for opts in (dict(failure='-fy /dev/rsd0a'),dict(failure='-fn /dev/rsd0k'),dict(skip='4'),
                     dict(extra='SALVAGE? no'),dict(extra='UNEXPECTED INCONSISTENCY')):
            with self.subTest(opts=opts):
                self.assertFalse(any(c.startswith('mount') for c in self.check_script(False,**opts)))

    def test_identity_required(self):
        self.nic.write_text('inet 10.137.0.78 255.255.255.0\n')
        self.assertNotIn('reboot',self.check_script(False))
        self.nic.write_text('inet 10.137.0.77 255.255.255.0\n')
        self.pub.write_text('ssh-ed25519 not-the-right-key\n')
        self.assertNotIn('reboot',self.check_script(False))
        self.pub.write_text(HOST+'\n'+HOST+'\n')
        self.assertNotIn('reboot',self.check_script(False))


class Offline(unittest.TestCase):
    def test_scratch_is_new_private_and_marked_per_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            disk=folder/'dev.raw'
            first=rescue._scratch(folder)
            self.assertEqual(disk.stat().st_mode & 0o777,0o600)
            self.assertEqual(disk.stat().st_size,16*1024**2)
            with disk.open('rb') as src:
                self.assertEqual(src.read(512),first.encode().ljust(512,b'\n'))
            with self.assertRaises(FileExistsError):
                rescue._scratch(folder)
            disk.unlink()
            self.assertNotEqual(first,rescue._scratch(folder))

    def test_no_network_and_fixed_boot_source(self):
        for kvm in (False,True):
            cmd = rescue._command(kvm)
            self.assertEqual(cmd[cmd.index('-nic')+1],'none')
            self.assertNotIn('-netdev',cmd)
            self.assertEqual(cmd[cmd.index('-boot')+1],'order=d,strict=on')
            self.assertIn('file=../disk.qcow2,if=virtio,format=qcow2',cmd)
            self.assertIn('file=dev.raw,if=virtio,format=raw',cmd)
            self.assertIn('file=boot.iso,if=ide,index=2,media=cdrom,format=raw,readonly=on',cmd)
            self.assertIn('-no-reboot',cmd)

    def test_all_stages_and_shutdown_required(self):
        markers = b''.join(b'NETVM_'+s.encode()+b'\r\n' for s in rescue.STAGES)
        sync = b'syncing disks... 1 done\r\n'
        self.assertFalse(rescue._verify(markers+sync))
        healthy=markers.replace(b'NETVM_UNMOUNT',b'GUEST_PROGRAMS_OK\r\nNETVM_UNMOUNT')
        self.assertTrue(rescue._verify(healthy+sync))
        self.assertFalse(rescue._verify(healthy+sync+b'GUEST_PROGRAMS_OK\r\n'))
        for bad in (markers, sync+markers, markers+sync+b'panic:',markers+markers+sync,
                    markers.replace(b'NETVM_VERIFY',b'NETVM_OTHER')+sync):
            with self.assertRaises(ValueError):
                rescue._verify(bad)

    def test_reject_unsafe_media_and_target_before_qemu(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(rescue.subprocess,'Popen') as launch:
            folder = Path(tmp)
            disk = folder/'disk.qcow2'
            disk.touch(0o600)
            with patch.object(rescue,'ISO',disk),self.assertRaisesRegex(ValueError,'SHA-256'):
                rescue.rescue(folder,PROFILE,HOST)
            with patch.object(os,'geteuid',return_value=0),self.assertRaisesRegex(ValueError,'root'):
                rescue.rescue(folder,PROFILE,HOST)
            os.link(disk,folder/'other')
            with self.assertRaisesRegex(ValueError,'копия'):
                rescue.rescue(folder,PROFILE,HOST)
            launch.assert_not_called()

    def test_script_validation(self):
        for ip in ('10.137.0.77; whoami','10.137.0.2','10.137.1.1'):
            with self.assertRaises(ValueError):
                rescue._script(dict(PROFILE,ip=ip),HOST,MARKER)
        with self.assertRaises(ValueError):
            rescue._script(PROFILE,HOST+'\nexit 0',MARKER)
        with self.assertRaises(ValueError):
            rescue._script(PROFILE,HOST,'invalid')
        body = rescue._script(PROFILE,HOST+' comment; ignored',MARKER)
        self.assertNotIn('ignored',body)
        subprocess.run(['/bin/sh','-n'],input=body,text=True,check=True)
