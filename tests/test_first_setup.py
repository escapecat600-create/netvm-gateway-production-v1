"""Fresh home with real OpenSSH. Hypervisor, host services and network are fakes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import admin_key as keys
import first_setup as first
import setup_wifi as wifi


class Home(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ,HOME=str(self.home)))
        os.environ.pop('SSH_PUB_KEY',None)
        self.enterContext(patch.object(keys,'ROOT',self.home))
        self.pub = self.home/'.ssh/netvm_gateway.pub'
        self.key = self.pub.with_suffix('')

    def generate(self):
        real = subprocess.run
        def gen(cmd,*a,**kw):
            self.assertEqual(cmd[0],'ssh-keygen')
            if '-t' in cmd:
                self.assertNotIn('-N',cmd)
                cmd = [*cmd,'-N','']
            return real(cmd,*a,**kw)
        with patch.object(subprocess,'run',side_effect=gen):
            self.assertEqual(keys.prepare(create=True),self.pub)

    def test_create_and_reuse(self):
        self.generate()
        old = self.key.read_bytes()
        self.assertEqual(self.key.stat().st_mode & 0o077,0)
        with keys.usable(keys.prepare(create=True)):
            self.assertEqual(self.key.read_bytes(),old)
        self.assertFalse((self.home/'.ssh/id_ed25519').exists())

    def test_encrypted_temporary_agent(self):
        self.pub.parent.mkdir(mode=0o700)
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','temporary-test-only','-f',str(self.key)],check=True)
        helper=self.home/'ask'
        helper.write_text('#!/bin/sh\necho temporary-test-only\n')
        helper.chmod(0o700)
        os.environ.update(SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE='force',SSH_AUTH_SOCK='')
        with patch.object(sys.stdin,'isatty',return_value=True):
            with keys.usable(keys.prepare()):
                sock = Path(os.environ['SSH_AUTH_SOCK'])
                self.assertTrue(sock.is_socket())
        self.assertFalse(sock.exists())
        self.assertEqual(os.environ['SSH_AUTH_SOCK'],'')

    def test_partial_or_symlink(self):
        self.pub.parent.mkdir()
        self.pub.write_text('keep')
        with self.assertRaises(ValueError):
            keys.prepare(create=True)
        self.key.symlink_to(self.pub)
        with self.assertRaises(ValueError):
            keys.prepare(create=True)
        self.assertEqual(self.pub.read_text(),'keep')

    def test_mismatch(self):
        self.generate()
        other = self.home/'other'
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(other)],check=True)
        self.pub.write_bytes(other.with_suffix('.pub').read_bytes())
        with self.assertRaises(ValueError):
            keys.prepare(create=True)

    def test_fresh_home_keeps_personal_key(self):
        self.pub.parent.mkdir(mode=0o700)
        user = self.pub.parent/'id_ed25519'
        user.write_text('personal')
        self.generate()
        self.assertEqual(user.read_text(),'personal')

    def test_existing_state_legacy(self):
        (self.home/'infra').mkdir()
        (self.home/'infra/terraform.tfstate').touch()
        self.assertEqual(keys.public_key(),self.home/'.ssh/id_ed25519.pub')
        with self.assertRaises(ValueError):
            keys.prepare(create=True)
        self.assertFalse(self.key.exists())

    def test_custom_path_never_created(self):
        os.environ['SSH_PUB_KEY']=str(self.home/'missing.pub')
        with self.assertRaises(ValueError):
            keys.prepare(create=True)
        self.assertFalse((self.home/'missing').exists())


class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.tmp/'terraform.tfstate'
        self.enterContext(patch.object(first,'STATE',self.state))
        self.enterContext(patch.object(first.cold,'POWER',self.tmp/'freebsd-power.json'))
        self.run = self.enterContext(patch.object(first,'run'))
        self.verify = self.enterContext(patch.object(first.verify,'main'))
        self.inventory = self.enterContext(patch.object(first.plan,'inventory'))
        self.pair = self.enterContext(patch.object(first.endpoint,'prepare'))
        self.prepare = self.enterContext(patch.object(first.lan,'prepare'))
        self.plan = self.enterContext(patch.object(first.plan,'main',return_value=('foo','a'*64)))
        self.apply = self.enterContext(patch.object(first.apply,'deploy',side_effect=lambda *a,**kw:self.state.touch()))

    def test_fresh(self):
        first.deploy(False,None)
        self.pair.assert_called_once()
        self.prepare.assert_called_once()
        self.plan.assert_called_once_with(final=True)
        self.apply.assert_called_once_with('foo','a'*64,private_display=True)
        self.assertEqual([Path(c.args[0]).name for c in self.run.call_args_list],
                         ['prepare_infra.sh','backup_state.sh'])
        self.verify.assert_called_once_with(wait=True,persistent=True)

    def test_failed_lan(self):
        self.prepare.side_effect=ValueError()
        with self.assertRaises(ValueError):
            first.deploy(False,None)
        self.apply.assert_not_called()
        self.verify.assert_not_called()

    def test_partial_apply(self):
        self.state.touch()
        self.apply.side_effect=OSError('interrupted')
        with self.assertRaises(OSError):
            first.deploy(False,None)
        self.assertEqual(Path(self.run.call_args.args[0]).name,'backup_state.sh')
        self.verify.assert_not_called()

    def test_resume(self):
        with patch.object(first,'existing',return_value='fw-id') as existing:
            first.deploy(True,None)
        existing.assert_called_once()
        self.pair.assert_not_called()
        self.verify.assert_called_once_with(wait=True,persistent=True,expected_uuid='fw-id')
        self.apply.assert_not_called()
        self.prepare.assert_not_called()

    def test_bad_state(self):
        with patch.object(first.plan,'run',side_effect=['default',json.dumps({'values':{'root_module':{'resources':[]}}})]):
            with self.assertRaises(ValueError):
                first.deploy(True,None)
        self.apply.assert_not_called()
        self.prepare.assert_not_called()
        self.verify.assert_not_called()

    def test_services_cancel(self):
        with patch.object(first,'active',side_effect=lambda unit:unit=='NetworkManager.service'), \
             patch.object(first.service_state,'inspect',return_value={'firewalld.service':{'ActiveState':'inactive'}}), \
             patch('builtins.input',return_value=''),self.assertRaises(ValueError):
            first.services(self.tmp)
        self.assertEqual(self.run.call_count,1)
        self.assertEqual(Path(self.run.call_args.args[-1]).name,'check_autostart.py')

    def test_port(self):
        bdf='0000:03:00.1'
        port='4-1:1.0'
        target=self.tmp/bdf/'usb4'/'4-1'/port
        target.mkdir(parents=True)
        (self.tmp/port).symlink_to(target)
        self.assertEqual(wifi.controller(port,{bdf:'matched'},self.tmp),'matched')
        for choice in (port,'4-1.2:1.0'):
            with self.assertRaises(ValueError):
                wifi.controller(choice,{},self.tmp)

    def test_changed_route(self):
        with patch.object(wifi.lan,'routes',return_value={'-4':[],'-6':[]}),self.assertRaises(ValueError):
            wifi.routes({'-4':[{'dst':'default','dev':'wifi'}],'-6':[]})

    def test_automatic_adapter_flow(self):
        fields = dict(zip(wifi.profiles.FIELDS,['0000:03:00.1','1111:2222','2','test']))
        digest = '3'*64
        folder = self.tmp/'build/sys-net-stages'/digest
        folder.mkdir(parents=True)
        (folder/'adapter.alias').write_text('usb:test')
        (self.tmp/'build/sys-net-selected').write_text(digest)
        with patch.object(wifi,'ROOT',self.tmp), patch.object(wifi,'candidates',return_value={}), \
             patch.object(wifi.wait_usb_adapter,'wait',return_value='4-1:1.0'), \
             patch.object(wifi,'controller',return_value=fields), patch.object(wifi.wifi,'USB',self.tmp), \
             patch.object(wifi.wifi,'select',return_value='usb:test'),patch.object(wifi.lan,'routes'), \
             patch.object(wifi,'routes'),patch.object(wifi.pci,'check') as check, \
             patch.object(wifi.pci,'enroll') as enroll,patch.object(wifi.subprocess,'run') as invoke:
            wifi.stage()
            check.assert_called_once_with(fields)
            enroll.assert_called_once_with('0000:03:00.1')
            self.assertEqual(invoke.call_args.kwargs['env']['NETVM_EXPECT_STAGE'],digest)
            self.assertEqual(invoke.call_args.kwargs['env']['NETVM_EXPECT_PCI'],' '.join(fields.values()))

    def test_running_guest_skips_rebuild(self):
        (self.tmp/'build').mkdir()
        def fake(cmd,*args):
            uuid='id' if args[0]=='sys-firewall' else 'net'
            return {'list':'sys-net','domuuid':'net','domstate':'running','dumpxml':f'<domain><uuid>{uuid}</uuid></domain>'}[cmd]
        with patch.object(wifi,'ROOT',self.tmp),patch.object(wifi.access,'pinned',return_value=('id',None,'known')), \
             patch.object(wifi.access,'main') as wifi_cli,patch.object(wifi.lan,'virsh',side_effect=fake), \
             patch.object(wifi.profiles,'execute'),patch.object(wifi,'stage') as stage, \
             patch.object(wifi.subprocess,'run') as run,patch.object(wifi,'launch') as launch:
            wifi.provision()
            stage.assert_not_called()
            self.assertEqual([Path(c.args[0][0]).name for c in run.call_args_list],['backup_state.sh'])
            guests={'sys-firewall':'id','sys-net':'net'}
            self.assertEqual(launch.call_args.args[:2],('running',guests))
            wifi_cli.assert_called_once_with(['wifi'],wait_radio=True,options={'wifi':None},expected=guests,
                                             prompt_adapter=False)

    def test_no_wifi_no_ansible(self):
        self.enterContext(patch('ssh_access.observe_wifi'))
        access=wifi.access
        with patch.object(access,'pinned',return_value=('id',None,'known')), \
             patch.object(access,'identity',return_value='id'),patch.object(access,'configure'), \
             patch.object(access.subprocess,'run',side_effect=subprocess.CalledProcessError(1,'ssh')) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                access.main(['configure'])
            self.assertEqual(run.call_count,1)
            self.assertEqual(run.call_args.args[0][0],'ssh')

    def test_setup_without_state_or_profile(self):
        (self.tmp/'build').mkdir()
        routes = {'observed':{},'-4':[{'dst':'default','dev':'wifi0'}],'-6':[]}
        with patch.object(first,'ROOT',self.tmp), patch.object(first.plan,'INFRA',self.tmp/'infra'), \
             patch.object(sys.stdin,'isatty',return_value=True), patch.object(os,'geteuid',return_value=1000), \
             patch.dict(os.environ,SSH_CONNECTION=''), patch.object(Path,'is_char_device',return_value=True), \
             patch.object(first.platform,'machine',return_value='x86_64'), \
             patch.object(first.lan,'routes',return_value=routes), patch.object(first.lan,'virsh',return_value=''), \
             patch.object(keys,'prepare',return_value=self.tmp/'key.pub') as prepare, \
             patch.object(keys,'usable'),patch.object(first,'check_connectivity'),patch.object(first,'services') as services:
            first.setup()
        prepare.assert_called_once_with(create=True)
        services.assert_called_once()
        self.verify.assert_called_once_with(wait=True,persistent=True)
        self.assertEqual(len(list((self.tmp/'build').glob('before-services-*/routes.json'))),1)

    def test_setup_blocks_interrupted_replacement(self):
        self.state.touch()
        first.cold._save(dict(phase='applying',operation='replace',identity={'uuid':'old'}))
        with patch.object(first.plan,'INFRA',self.tmp),patch.object(sys.stdin,'isatty',return_value=True), \
             patch.object(os,'geteuid',return_value=1000),patch.dict(os.environ,SSH_CONNECTION=''), \
             patch.object(Path,'is_char_device',return_value=True),patch.object(first.platform,'machine',return_value='x86_64'), \
             patch.object(first,'services') as services, self.assertRaisesRegex(ValueError,'Незавершённая'):
            first.setup()
        services.assert_not_called()
        self.apply.assert_not_called()
        self.verify.assert_not_called()

    def test_existing_state_checks_key_and_both_uuids(self):
        pub=self.tmp/'key.pub'
        pub.write_text('ssh-ed25519 abc example')
        vals={'libvirt_domain':dict(id='vm'),'libvirt_network':dict(id='wan'),
              'local_file':dict(content=(first.ROOT/'ansible/inventory.yml').read_text()),
              'libvirt_cloudinit_disk':dict(user_data=json.dumps({'users':[
              dict(name='root',ssh_authorized_keys=['ssh-ed25519 abc'])]}),
              network_config=json.dumps({'version':2,'ethernets':{
                  'vtnet0':{'addresses':[first.endpoint.deployed().ip+'/24']},
                  'vtnet1':{'addresses':['10.137.1.2/24'],'gateway4':'10.137.1.1'}}}))}
        entries=[dict(address=a,type=a.split('.')[0],values=vals.get(a.split('.')[0],{})) for a in first.plan.EXPECTED]
        data=json.dumps({'values':{'root_module':{'resources':entries}}})
        for vm,wan,key,ok in [('vm','wan','abc',True),('vm','other','abc',False),
                              ('other','wan','abc',False),('vm','wan','def',False)]:
            pub.write_text('ssh-ed25519 '+key)
            with patch.object(first.plan,'run',side_effect=['default',data]), \
                 patch.object(first.lan,'virsh',side_effect=[vm,wan]):
                if ok:
                    first.existing(pub)
                else:
                    with self.assertRaises(ValueError):
                        first.existing(pub)
