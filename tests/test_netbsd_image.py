"""Offline image contract. No guest, download or system changes in unit tests."""
import base64
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import netbsd_image as image


def key(n):
    raw = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes([n])*32
    return 'ssh-ed25519 '+base64.b64encode(raw).decode('ascii')


LAN, ADMIN, HOST = '10.137.0.49',key(1),key(2)
START = (b'NETVM_DISK\nNETVM_SET_base\nNETVM_SET_etc\nNETVM_SET_kern-GENERIC\n'
         b'NETVM_SET_modules\nNETVM_SET_comp\nNETVM_SETUP\nNETVM_SSH\n')
KEY = ('NETVM_HOSTKEY '+HOST+' root@sys-netbsd\r\n').encode()
OFF = b'[  16.453635] acpi0: entering state S5\r\n'
INSTALL = START+KEY+b'NETVM_UNMOUNTED\n'+OFF
VERIFY = b'NETVM_CHECK\n'+KEY+b'NETVM_CHECKED\nsyncing disks... done\n'+OFF


class NetBSDImage(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_guest_script_and_shell(self):
        body = image._script(LAN,ADMIN+" comment'; touch /oops\n")
        self.assertNotIn('/oops',body)
        self.assertNotIn('3proxy',body)
        self.assertNotIn('pkg_add',body)
        self.assertNotIn('10.137.2.',body)
        for text in ('net.inet.ip.forwarding=0','net.inet6.ip6.forwarding=0',
                     'no_swap=YES','inetd=NO','ntpd=NO','sshd=YES','npf=YES',
                     'chmod 600 /etc/npf.conf /etc/npf.boot.conf', 'disklabel -R -r',
                     '10.137.3.2 netmask 255.255.255.252','hostname=sys-netbsd',
                     'PasswordAuthentication no','AuthenticationMethods publickey',
                     'DisableForwarding yes','AllowUsers root@10.137.0.2',ADMIN,
                     f'ListenAddress {LAN}','/usr/sbin/sshd -t','npfctl validate',
                     f'from 10.137.0.2 to {LAN} port 22','block all','netvm-ipv4'):
            self.assertIn(text,body)
        for name in ('GUEST','VERIFY','IPV4'):
            script = body.split(f"<<'{name}'\n")[1].split(f'\n{name}\n')[0]
            subprocess.run(['/bin/sh','-n'],input=script,text=True,timeout=3,check=True)
        for script in (image.START,body):
            subprocess.run(['/bin/sh','-n'],input=script,text=True,timeout=3,check=True)

    def test_invalid_key_or_address(self):
        for addr in ('10.137.0.0','10.137.0.255','10.137.0.2','10.137.3.2',LAN+'; exit 0'):
            with self.assertRaises(ValueError):
                image._script(addr,ADMIN)
        for data in ('ssh-rsa invalid',ADMIN+'\n'+HOST):
            with self.assertRaises(ValueError):
                image._script(LAN,data)

    def test_qemu_has_no_uplink(self):
        for verify in (True,False):
            cmd = image._command(False,verify=verify)
            self.assertEqual(cmd[cmd.index('-nic')+1],'none')
            netdevs = [cmd[i+1] for i,v in enumerate(cmd) if v=='-netdev']
            self.assertEqual(netdevs,['hubport,id=n0,hubid=0','hubport,id=n1,hubid=1'] if verify else [])
            self.assertEqual('-cdrom' in cmd,not verify)

    def test_serial_requires_every_stage_and_shutdown(self):
        for data,verified in ((INSTALL,False),(VERIFY,True)):
            self.assertEqual(image._result(data,verify=verified),HOST)
            for bad in (b'panic: trap\n'+data,data.replace(OFF,b''),KEY+data,
                        data.replace(KEY,b''),data.replace(KEY,b'NETVM_HOSTKEY bad\n'),
                        b'NETVM_INSTALL_FAILED\n'+data):
                with self.assertRaises(ValueError):
                    image._result(bad,verify=verified)

    def test_media_rechecks_signed_hash_before_patching(self):
        iso = self.work/'source.iso'
        iso.write_bytes(b'changed')
        with patch.object(image.subprocess,'check_output') as xorriso:
            with self.assertRaisesRegex(ValueError,'SHA-512'):
                image._media(self.work,iso,'boot')
            xorriso.assert_not_called()
        self.assertEqual(iso.read_bytes(),b'changed')

    def test_rejects_bad_extent_and_retains_source(self):
        source = self.work/'source.iso'
        source.write_bytes(bytes(10240))
        table = "File data lba:  0 , 2 , 1 , 2048 , '/etc/rc'\n"
        with (patch.object(image,'ISO_SHA512',hashlib.sha512(source.read_bytes()).hexdigest()),
              patch.object(image.subprocess,'check_output',return_value=table*2)):
            with self.assertRaisesRegex(ValueError,'/etc/rc'):
                image._media(self.work,source,'boot')
        self.assertEqual(source.read_bytes(),bytes(10240))

    def test_unverified_disk_is_never_published(self):
        disk = self.work/'final.qcow2'
        def create(args,**kwargs):
            if args[:2]==['qemu-img','create']:
                args[-2].touch()
        with (patch.object(image.os,'geteuid',return_value=1000),
              patch.object(image,'fetch'),patch.object(image,'_media'),
              patch.object(image.subprocess,'run',side_effect=create),
              patch.object(image,'_session',side_effect=[HOST,key(3),ADMIN])):
            for _ in range(2):
                with self.assertRaisesRegex(ValueError,'Ключ SSH'):
                    image.build(self.work,disk,LAN,ADMIN)
                self.assertFalse(disk.exists())
            disk.write_bytes(b'existing')
            with self.assertRaises(FileExistsError):
                image.build(self.work,disk,LAN,ADMIN)
            self.assertEqual(disk.read_bytes(),b'existing')
