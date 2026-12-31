"""OS selection across the plan, existing state and service staging (offline)."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import endpoint
import firewall_os as guest
import first_setup as setup
import gateway_service as service
import plan_infra as plan
import prepare_openbsd
import ssh_access as access
from state_file import write_json

ADMIN = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'A'*43
HOST = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'B'*43


class Installation(unittest.TestCase):
    def setUp(self):
        root = self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for module in (plan, setup, endpoint, access, guest):
            self.enterContext(patch.object(module,'ROOT',root))
        self.enterContext(patch.object(plan,'INFRA',root/'infra'))
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected process')))
        (root/'infra').mkdir()
        shutil.copy(ROOT/'PROJECT_MANIFEST.yaml',root)
        (root/'ansible').mkdir()
        for name in ('ansible.cfg','openbsd.yml'):
            shutil.copy(ROOT/'ansible'/name,root/'ansible')
        shutil.copytree(ROOT/'ansible/roles',root/'ansible/roles')
        guest.choose('openbsd',root,save=True)
        self.pub = root/'admin.pub'
        self.pub.write_text(ADMIN+' test')
        ep = self.ep = endpoint.prepare(root,ip='10.137.0.49',port=54321)
        write_json(root/guest.RECEIPT,dict(version='8.0',lan_ip=ep.ip,admin=ADMIN,host_key=HOST,base_sha256='a'*64))
        self.binding = hashlib.sha256((root/guest.RECEIPT).read_bytes()).hexdigest()
        inventory = yaml.safe_dump(endpoint.expected_inventory(root,ep))
        (root/'ansible/inventory.yml').write_text(inventory)
        self.resources = dict(
            libvirt_network=dict(id='wan',name=plan.WAN,bridge='virbr-netwan',mode='none',autostart=True),
            libvirt_volume=dict(name='sys-firewall.qcow2',pool='default',format='qcow2',
                                base_volume_id=str(guest.SYSTEMS['openbsd'].base),size=8589934592),
            libvirt_domain=dict(id='vm',name='sys-firewall',memory=512,vcpu=1,running=True,autostart=False,
                                network_interface=[dict(network_name=n) for n in (plan.LAN,plan.WAN)]),
            local_file=dict(filename='./../ansible/inventory.yml',content=inventory))
        self.changes = [dict(address=a,type=t,change=dict(actions=['create'],after=self.resources[t]))
                        for a in plan.expected_resources() for t in [a.split('.')[0]]]
        self.outputs = dict(openbsd_installation_sha256=dict(value=self.binding))
        self.preview = dict(resource_changes=self.changes,planned_values=dict(outputs=self.outputs),
                            variables={k:dict(value=v) for k,v in dict(firewall_os='openbsd',**ep.variables()).items()})
        self.base = self.enterContext(patch.object(prepare_openbsd,'verify_base'))

    def test_only_the_personal_image_and_four_expected_resources(self):
        self.assertEqual(len(self.changes),4)
        plan.review(self.preview)
        plan.check_parameters(self.preview,ADMIN,new=True)
        self.base.assert_called_once_with('a'*64)
        self.changes.append(dict(address='libvirt_cloudinit_disk.freebsd_seed["sys-firewall"]',
                                 change=dict(actions=['create'])))
        with self.assertRaises(ValueError):
            plan.review(self.preview)

    def test_plan_rejects_seed_wrong_os_unknown_disk_and_receipt_change(self):
        for target, key, wrong in (
            (self.resources['libvirt_domain'],'cloudinit','seed.iso'),
            (self.preview['variables']['firewall_os'],'value','freebsd'),
            (self.resources['libvirt_volume'],'base_volume_id',plan.BASE),
            (self.outputs['openbsd_installation_sha256'],'value','f'*64)):
            with self.subTest(key=key), patch.dict(target,{key:wrong}), self.assertRaises(ValueError):
                plan.check_parameters(self.preview,ADMIN,new=True)
        self.base.assert_not_called()

    def test_partial_publication_cannot_be_applied_or_resumed_as_complete(self):
        write_json(self.root/guest.PENDING,{})
        with self.assertRaises(ValueError):
            plan.check_parameters(self.preview,ADMIN,new=True)
        with self.assertRaises(ValueError):
            self.existing()
        self.base.assert_not_called()

    def test_wrong_interface_names_in_selected_os_manifest_stop_validation(self):
        path = self.root/'PROJECT_MANIFEST.yaml'
        manifest = yaml.safe_load(path.read_text())
        manifest['firewall_guest']['operating_systems']['openbsd']['interfaces'].reverse()
        path.write_text(yaml.safe_dump(manifest))
        with self.assertRaisesRegex(ValueError,'манифест'):
            endpoint.deployed(self.root)

    def existing(self, *, check_key_for=None):
        resources = [dict(address=c['address'],type=c['type'],values=c['change']['after']) for c in self.changes]
        state = dict(values=dict(outputs=self.outputs,root_module=dict(resources=resources)))
        with patch.object(plan,'run',side_effect=['default',json.dumps(state)]), \
             patch.object(setup.lan,'virsh',side_effect=['vm','wan']), \
             patch.object(setup.verify.admin_key,'public_key',return_value=self.pub):
            if check_key_for is not None:
                return setup.verify.openbsd_key(self.ep,check_key_for)
            return setup.existing(self.pub)

    def test_initial_pin_checks_state_before_using_the_offline_public_key(self):
        self.assertEqual(self.existing(check_key_for='vm'),HOST)
        with self.assertRaises(ValueError):
            self.existing(check_key_for='other')
        self.outputs.clear()
        with self.assertRaises(ValueError):
            self.existing(check_key_for='vm')

    def test_resume_bound_to_guest_disk_and_offline_key(self):
        self.assertEqual(self.existing(),'vm')
        with patch.dict(self.resources['libvirt_volume'],base_volume_id=plan.BASE),self.assertRaises(ValueError):
            self.existing()
        with patch.dict(self.resources['libvirt_domain'],cloudinit='seed.iso'),self.assertRaises(ValueError):
            self.existing()
        data = guest.receipt(self.ep,ADMIN,self.root)
        write_json(self.root/guest.RECEIPT,dict(data,host_key=HOST[:-1]+'C'))
        with self.assertRaises(ValueError):
            self.existing()

    def test_service_check_uses_offline_key_before_contacting_alpine(self):
        with patch.object(access.admin_key,'public_key',return_value=self.pub), \
             patch.object(access,'pinned',return_value=('vm',None,self.ep.ip+' '+ADMIN)) as pinned, \
             self.assertRaises(ValueError):
            access.main(['configure'])
        pinned.assert_called_once_with('sys-firewall',self.ep.ip)

    def test_service_failure_precedes_controller_handoff(self):
        import setup_wifi
        with patch.object(setup_wifi,'provision') as attach, \
             patch.object(setup.socks_blocklist,'load',return_value=[]), \
             patch.object(service,'fetch',side_effect=ValueError('bad archive')) as fetch:
            with self.assertRaisesRegex(ValueError,'bad archive'):
                setup.dev_stack(dict(wifi={},service='socks',auth=None),{})
            with self.assertRaisesRegex(ValueError,'реализации'):
                setup.dev_stack(dict(wifi={},service='openvpn',auth=None),{})
            fetch.assert_called_once_with(self.root,service.PROXY_URL,service.PROXY_SHA256)
            attach.assert_not_called()

    def test_role_snapshot_contains_only_selected_implementation(self):
        archive = self.root/'src'
        archive.write_bytes(b'archive')
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        with patch.object(service,'fetch',return_value=archive) as fetch,patch.object(service,'PROXY_SHA256',digest):
            for name in ('openvpn','tor','../freebsd_gateway'):
                with self.assertRaises(ValueError):
                    service.snapshot(self.root,name)
            fetch.assert_not_called()
            contents = service.snapshot(self.root,'socks')
            fetch.assert_called_once_with(self.root,service.PROXY_URL,digest)
            self.assertEqual(contents['site.yml'],(self.root/'ansible/openbsd.yml').read_bytes())
            self.assertEqual(contents['roles/openbsd_socks/files/3proxy.tar.gz'],b'archive')
            self.assertIn(b'OpenBSD 8.0 amd64',contents['roles/openbsd_socks/tasks/main.yml'])
            script = contents['roles/openbsd_socks/files/build.sh']
            self.assertIn(digest.encode(),script)
            self.assertIn(b'3proxy-1.0.6/src',script)
            self.assertNotIn(b'@SOURCE@',script)
            self.assertTrue(all(not k.startswith('roles/freebsd_gateway/') for k in contents))
            self.assertEqual(contents['roles/openbsd_socks/templates/3proxy.cfg.j2'],
                             (ROOT/'services/socks/3proxy.cfg.j2').read_bytes())
            archive.write_bytes(b'changed')
            with self.assertRaises(ValueError):
                service.snapshot(self.root,'socks')

    def test_dns_and_guest_checks_are_os_specific(self):
        role = service.resolve(self.root,'socks')
        def query(cmd):
            self.assertEqual(cmd,'dig @9.9.9.9 cdn.openbsd.org A')
            return ';; status: NOERROR,\n;; ANSWER SECTION:\ncdn.openbsd.org. 60 IN A 1.1.1.1\n'
        service.verify_dns(role,'9.9.9.9',query)
        with self.assertRaises(ValueError):
            service.verify_dns(role,'9.9.9.9',lambda c:query(c).replace('NOERROR','SERVFAIL'))
        checks = setup.verify.login_checks(self.ep.ip,guest.system())
        for part in ('OpenBSD',self.ep.ip,'ifconfig vio0','ifconfig vio1','net.inet.ip.forwarding'):
            self.assertIn(part,checks)
        self.assertNotIn('vtnet',checks)
