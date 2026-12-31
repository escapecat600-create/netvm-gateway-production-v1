"""Check Ansible's isolated target with synthetic pins, profiles and subprocesses."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import endpoint
import gateway_service as service
from parallel_profile import OPENBSD as p
import ssh_access as access
from state_file import write_json


class ParallelPlaybook(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory = self.root/'.netvm-parallel'
        self.enterContext(patch.multiple(p,ROOT=self.root,DIRECTORY=directory,PROFILE=directory/'profile.json',
                                         BUNDLE=directory/'image',BINDING=directory/'disk.json'))
        self.enterContext(patch.object(access,'ROOT',self.root))
        shutil.copytree(ROOT/'ansible',self.root/'ansible')
        shutil.copyfile(ROOT/'PROJECT_MANIFEST.yaml',self.root/'PROJECT_MANIFEST.yaml')
        (self.root/'socks-blocklist.txt').write_text('example.test\n')
        (self.root/'infra').mkdir()
        (self.root/'infra/terraform.tfstate').touch()
        self.primary = endpoint.Endpoint('10.137.0.44',19457)
        write_json(self.root/endpoint.PROFILE,self.primary.variables())
        self.inventory = self.root/'ansible/inventory.yml'
        self.original = yaml.safe_dump(endpoint.expected_inventory(self.root,self.primary))
        self.inventory.write_text(self.original)
        admin = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'A'*43
        pub = self.root/'key.pub'
        pub.write_text(admin)
        pub.with_suffix('').touch()
        self.enterContext(patch.object(access.admin_key,'public_key',return_value=pub))
        self.profile = p.select(admin,ip='10.137.0.77',port=50123)
        self.ep = p.pair(self.profile)
        self.uid = self.profile['uuid']
        self.fw_id,self.net_id = str(uuid4()),str(uuid4())
        self.ids = {'sys-firewall':self.fw_id,'sys-net':self.net_id,p.NAME:self.uid}
        self.enterContext(patch.object(access,'identity',side_effect=self.ids.__getitem__))
        host = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'B'*43
        p.BUNDLE.mkdir(mode=0o700)
        write_json(p.BUNDLE/'receipt.json',dict(profile=self.profile,host_key=host,sha256='a'*64,wan=p.WAN))
        write_json(p.BINDING,dict(receipt=p.receipt(self.profile)[1],inode='1',primary_uuid=self.fw_id,
                                  net_uuid=self.net_id,lan_peer='52:54:00:11:22:33',wan_peer=p.mac(self.uid,'alpine')))
        self.pin = self.root/self.uid
        self.pin.write_text(f'{self.ep.ip} {host}\n')
        self.pin.chmod(0o600)
        self.enterContext(patch.object(access.verify,'pin_path',side_effect=lambda uid:self.root/uid))
        archive = self.root/'source.tar.gz'
        archive.write_bytes(b'local sample')
        self.enterContext(patch.object(service,'fetch',return_value=archive))
        self.enterContext(patch.object(service,'PROXY_SHA256',hashlib.sha256(archive.read_bytes()).hexdigest()))
        self.load = self.enterContext(patch.object(access.socks_auth,'load',return_value=None))
        self.staged = self.enterContext(patch.object(access.socks_auth,'staged'))
        self.launch = self.enterContext(patch.object(subprocess,'run'))

    def apply(self, *, inventory=None, auth=None, ep=None):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            config = Path(tmp)/'ssh.conf'
            config.write_text('primary only')
            access.playbook(config,inventory,self.fw_id,self.net_id,ep or self.ep,auth,parallel_id=self.uid)
            self.assertEqual(config.read_text(),'primary only')

    def test_isolated_target_exact_pin_and_no_primary_credentials(self):
        def verify(cmd, *, cwd, env, check):
            self.assertTrue(check)
            self.assertEqual('--syntax-check' in cmd,self.launch.call_count==1)
            self.assertNotIn('--extra-vars',cmd)
            self.assertEqual(cmd[cmd.index('--limit')+1],'sys-firewall')
            path = Path(cmd[cmd.index('-i')+1])
            self.assertEqual(path,cwd/'inventory.yml')
            self.assertNotEqual(path,self.inventory)
            inventory = endpoint.expected_inventory(self.root,self.ep)
            inventory['all']['hosts']['sys-firewall'].update(wan_ip='10.137.2.2',upstream_gw='10.137.2.1',
                                                             netvm_parallel=True,netvm_socks_deny=['example.test'])
            self.assertEqual(yaml.safe_load(path.read_text()),inventory)
            self.assertEqual((cwd/'site.yml').read_bytes(),(self.root/'ansible/openbsd.yml').read_bytes())
            self.assertEqual([x.name for x in (cwd/'roles').iterdir()],['openbsd_socks'])
            self.assertEqual((cwd/'roles/openbsd_socks/files/socks_log_dir.sh').read_bytes(),
                             (ROOT/'scripts/socks_log_dir.sh').read_bytes())
            self.assertFalse((cwd.parent/'credentials.json').exists())
            self.assertNotIn('ANSIBLE_SSH_COMMON_ARGS',env)
            self.assertEqual(env['ANSIBLE_HOST_KEY_CHECKING'],'True')
            cfg = Path(env['ANSIBLE_SSH_ARGS'].split()[1])
            self.assertEqual(cfg,cwd/'parallel-ssh.conf')
            self.assertIn(f'Host {self.ep.ip}\n',cfg.read_text())
            self.assertNotIn('ProxyJump',cfg.read_text())
            self.assertNotIn(self.primary.ip,cfg.read_text())
            pin = cwd/'parallel.known_hosts'
            self.assertIn('UserKnownHostsFile '+str(pin),cfg.read_text())
            self.assertEqual(pin.read_bytes(),self.pin.read_bytes())
            self.assertEqual(pin.stat().st_mode & 0o777,0o400)
        self.launch.side_effect = verify
        with patch.dict(os.environ,ANSIBLE_SSH_COMMON_ARGS='old'):
            self.apply()
        self.assertEqual(self.launch.call_count,2)
        self.assertEqual([call.args for call in self.load.call_args_list],[(self.primary,)]*2)
        self.staged.assert_not_called()
        self.assertEqual(self.inventory.read_text(),self.original)
        self.assertEqual(service.resolve(self.root,'socks'),service.SERVICES['socks']['freebsd'])

    def test_refuse_primary_target_primary_auth_and_unconfirmed_pin(self):
        for kwargs in (dict(ep=self.primary),dict(inventory={'all':{}}),dict(auth={'user':'bob'})):
            with self.assertRaises(ValueError):
                self.apply(**kwargs)
        self.load.return_value = dict(user='bob',password='private')
        with self.assertRaisesRegex(ValueError,'iponly'):
            self.apply()
        self.load.return_value = None
        self.pin.write_text('different')
        with self.assertRaises(ValueError):
            self.apply()
        self.pin.unlink()
        with self.assertRaises(ValueError):
            self.apply()
        self.launch.assert_not_called()
        self.staged.assert_not_called()

    def test_uuid_drift_stops_each_phase(self):
        for name,uid in self.ids.copy().items():
            for after_syntax in (False,True):
                with self.subTest(name=name,after_syntax=after_syntax):
                    self.launch.reset_mock()
                    self.launch.side_effect = lambda *a,**kw:self.ids.update({name:str(uuid4())})
                    if not after_syntax:
                        self.ids[name] = str(uuid4())
                    with self.assertRaises(ValueError):
                        self.apply()
                    self.assertEqual(self.launch.call_count,int(after_syntax))
                    self.ids[name] = uid

    def test_changed_pin_config_or_auth_aborts_before_apply(self):
        for name in ('parallel-ssh.conf','parallel.known_hosts','credentials','binding'):
            def change(cmd, *, cwd, **kwargs):
                if name=='credentials':
                    self.load.return_value = {'user':'bob','password':'private'}
                elif name=='binding':
                    write_json(p.BINDING,dict(p.binding(self.profile),inode='2'))
                else:
                    (cwd/name).chmod(0o600)
                    (cwd/name).write_text('changed')
            self.launch.reset_mock()
            self.load.return_value = None
            self.launch.side_effect = change
            with self.assertRaises(ValueError):
                self.apply()
            self.assertEqual(self.launch.call_count,1)
            self.staged.assert_not_called()
