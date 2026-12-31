"""Offline checks for independent NetBSD provisioning and service activation."""
import hashlib
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import netbsd_platform as base
import netbsd_service as service

IP = '10.137.0.49'
PORT = 54321
PROFILE = dict(ip=IP,port=PORT)


class Policy(unittest.TestCase):
    def test_base_management_only(self):
        rules = base.npf_policy(IP)
        self.assertIn('normalize: "random-id"',rules)
        self.assertIn('from 10.137.0.2 to '+IP+' port 22 ',rules)
        self.assertEqual(rules.count('pass '),1)
        self.assertNotIn('vioif1',rules)
        self.assertTrue(rules.endswith('    block all\n}\n'))
        subprocess.run(['sh','-n'],input=base.login_checks(IP),text=True,check=True)

    def test_restrict_outbound_dns_and_private_networks(self):
        rules = base.npf_policy(IP,PORT)
        self.assertEqual(rules.count('pass '),5)
        self.assertEqual(rules.count('from 10.137.3.2 to 9.9.9.9 port 53 '),2)
        self.assertEqual(rules.count('proto udp '),1)
        self.assertIn(f'from 10.137.0.2 to {IP} port {PORT} ',rules)
        self.assertIn('10.0.0.0/8',rules)
        order = ['to $nonpublic','to 9.9.9.9 port 53','to any port 53','from 10.137.3.2 to any','block all']
        self.assertEqual(sorted(order,key=rules.index),order)

    def test_address_interpolation_rejects_host_and_injection(self):
        for ip in ('10.137.0.2','10.137.0.0','10.137.0.255','10.137.1.1',IP+';exit'):
            with self.assertRaises(ValueError):
                base.login_checks(ip)
            with self.assertRaises(ValueError):
                base.npf_policy(ip)
        for port in (1024,65536,'1234',False):
            with self.assertRaises(ValueError):
                base.npf_policy(IP,port)


class Service(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root/'archive'
        self.source.write_bytes(b'local sample')
        self.enterContext(patch.object(service,'ROOT',self.root))
        self.enterContext(patch.object(service,'PROXY_SHA256',hashlib.sha256(self.source.read_bytes()).hexdigest()))
        (self.root/'socks-blocklist.txt').write_text('Example.TEST\n192.0.2.0/24\n')
        self.enterContext(patch.object(service.os,'geteuid',return_value=1000))
        self.route = self.enterContext(patch.object(service.transition,'check_proxy_route'))
        self.probe = self.enterContext(patch.object(service.transition,'probe'))
        self.transport = service._ssh
        self.ssh = self.enterContext(patch.object(service,'_ssh'))

    def test_shared_template_and_syntax(self):
        with tarfile.open(fileobj=BytesIO(service.payload(PROFILE,self.source))) as archive:
            files = {f.name:archive.extractfile(f).read() for f in archive}
        self.assertEqual(set(files),{'npf.conf','3proxy.cfg','prepare.sh','activate.sh','netvmproxy',
                                    '3proxy.tar.gz','socks_log_dir.sh'})
        self.assertEqual(files['socks_log_dir.sh'],service.socks_log_dir())
        self.assertIn(b'sh socks_log_dir.sh',files['prepare.sh'])
        self.assertIn(b"uname -r)\" = '11.1'",files['prepare.sh'])
        self.assertIn(b'3proxy-1.0.6/src',files['prepare.sh'])
        for name in ('activate.sh','prepare.sh','netvmproxy','socks_log_dir.sh'):
            subprocess.run(['sh','-n'],input=files[name],check=True)
        for name in ('3proxy.cfg','npf.conf','3proxy.tar.gz','socks_log_dir.sh'):
            self.assertIn(hashlib.sha256(files[name]).hexdigest().encode(),files['prepare.sh'])
        config = files['3proxy.cfg'].decode()
        self.assertIn('daemon\nlog /var/log/netvm-socks/socks.log H\nrotate 24\nlogformat ',config)
        self.assertIn('auth iponly',config)
        self.assertIn('deny * * example.test * CONNECT',config)
        self.assertIn('deny * * 192.0.2.0/24 * CONNECT',config)
        self.assertIn('allow * 10.137.0.2 * * CONNECT',config)
        self.assertNotIn('dnspr',config)
        self.assertNotIn('admin',config)
        self.assertIn(f'socks -p{PORT} -i{IP} -e10.137.3.2',config)

    def test_changed_source_and_bad_acl_stop_before_ssh(self):
        (self.root/'socks-blocklist.txt').write_text('bad.example;deny *\n')
        with self.assertRaises(ValueError):
            service.configure('pinned',PROFILE,self.source)
        self.source.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'архив'):
            service.configure('pinned',PROFILE,self.source)
        self.ssh.assert_not_called()

    def test_fresh_channel_ack_follows_probe(self):
        self.ssh.side_effect = [b'/root/netvmproxy.a1b2c3d4e5',b'',b'',b'ready',b'']
        service.configure('pinned',PROFILE,self.source)
        self.route.assert_called_once_with((IP,PORT))
        self.probe.assert_called_once_with((IP,PORT))
        commands=[c.args[2] for c in self.ssh.call_args_list]
        self.assertIn('nohup sh activate.sh',commands[2])
        self.assertIn('test "$2" != "$(cat channel)"',commands[4])
        self.assertIn('touch confirmed',commands[4])
        self.assertTrue(all('touch confirmed' not in cmd for cmd in commands[:4]))
        for command in commands:
            subprocess.run(['sh','-n'],input=command,text=True,check=True)

    def test_pinned_ssh_never_reuses_existing_channel(self):
        with patch.object(service.subprocess,'run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b'ready\n'
            self.assertEqual(self.transport(Path('/tmp/test.conf'),IP,'echo ready'),b'ready')
            args = run.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes',args)
            self.assertIn('ClearAllForwardings=yes',args)
            self.assertIn('ForwardAgent=no',args)
            self.assertEqual(args[args.index('-S')+1],'none')
            self.assertEqual(args[-2],IP)

    def test_no_confirmation_on_bad_gateway_or_endpoint(self):
        self.ssh.side_effect = [b'/root/netvmproxy.a1b2c3d4e5',b'',b'',b'ready',b'']
        self.probe.side_effect = ValueError('bad endpoint')
        with self.assertRaisesRegex(RuntimeError,'bad endpoint'):
            service.configure('pinned',PROFILE,self.source)
        self.assertFalse(any('touch confirmed' in c.args[2] for c in self.ssh.call_args_list))
        self.assertIn('touch cancel',self.ssh.call_args_list[-1].args[2])
        self.ssh.reset_mock()
        self.ssh.side_effect = [b'/root/netvmproxy.12345;exit']
        with self.assertRaisesRegex(ValueError,'каталог'):
            service.configure('pinned',PROFILE,self.source)
        self.assertEqual(self.ssh.call_count,1)
