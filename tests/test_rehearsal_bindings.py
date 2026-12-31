"""Generate private synthetic registrations, including the two-name manifest."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rehearsal_bindings as b
import rehearsal_sources


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj).encode()


def write(path,raw):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o600)


def fixture():
    # The caller exercises serialized bytes and hashes, not real disk contents.
    data = {k:k.encode() for k in b.SAVED|b.PROTECTED}
    uid,net,wan = (str(uuid4()) for _ in range(3))
    admin = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'a'*43
    ep = b.endpoint.LEGACY
    macs = ['52:54:00:11:22:0'+str(i) for i in range(4)]
    def nic(i,name):
        return f'<interface type="network"><source network="{name}"/><model type="virtio"/><mac address="{macs[i]}"/></interface>'
    def domain(name,key,devices):
        data[f'before-pci/{name}.xml'] = (f'<domain><name>{name}</name><uuid>{key}</uuid>'
                                           f'<devices>{devices}</devices></domain>').encode()
    disk = b.locations.FREEBSD_DISK
    cd = b.locations.FREEBSD_SEED
    domain(b.nodes.PRIMARY,uid,nic(0,b.topology.LAN)+nic(1,b.topology.WAN)+
           f'<disk type="volume" device="disk"><source pool="default" volume="{disk.name}"/><driver type="qcow2"/></disk>'
           f'<disk type="file" device="cdrom"><source file="{cd}"/></disk>')
    domain(b.nodes.UPLINK,net,nic(2,b.topology.WAN)+
           f'<disk type="file" device="disk"><source file="{b.locations.ALPINE_DISK}"/><driver name="qemu" type="qcow2"/>'
           '<target dev="vda" bus="virtio"/></disk><hostdev type="pci" managed="yes"><source>'
           '<address domain="0" bus="1" slot="0" function="0"/></source></hostdev>')
    cfg = dict(USB_PCI_BDF='0000:01:00.0',USB_PCI_ID='1111:2222',USB_IOMMU_GROUP='1',
               USB_PCI_PATH='pci0000:00/00.0/1111:2222')
    hw = dict(version=1,machine='a'*64,active='test',profiles={'test':cfg})
    data['hardware/'+hw['machine']+'.json'] = data['before-pci/profiles.json'] = encode(hw)
    peers = {}
    for i,node in enumerate(b.nodes.ADDITIONAL,1):
        key = str(uuid4())
        p = dict(b.gateways.Gateway(node).metadata(),admin=admin,primary=ep.uri,uuid=key,
                 ip='10.137.0.'+str(i+20),port=3000+i,token=str(i)*32)
        peers[node.name] = dict(mac=b.gateways.mac(key,'alpine'),token=p['token'])
        folder = node.role+'/'
        data[folder+'profile.json'] = encode(p)
        receipt = encode(dict(profile=p,host_key=admin[:-43]+str(i)*43,wan=node.address,
                              sha256=sha(data[folder+'image/base.qcow2'])))
        data[folder+'image/receipt.json'] = receipt
        data[folder+'disk.json'] = data[folder+'configured.json'] = encode(dict(
            primary_uuid=uid,net_uuid=net,inode=str(i+20),lan_peer=macs[3],wan_peer=peers[node.name]['mac'],
            receipt=sha(receipt)))
    stage = sha(data['uplink/stage/sys-net.qcow2'])
    data['uplink/stage/checksums'] = ''.join(value+'  '+name+'\n' for value,name in zip(
        (stage,)+('b'*64,)*4,('sys-net.qcow2','inputs','base.sha512','adapter.alias','adapter.info'))).encode()
    data['uplink/selected'] = b'b'*64+b'\n'
    data['uplink.json'] = encode(dict(file=[1,2],phase='started',sha256=stage,temporary='.netvm-abcdefgh',
        wifi_control=b.uplink.WIFI_CONTROL,uuid=net,config=cfg,wifi_helper_sha256='1'*64,parallel_helper_sha256='2'*64,
        parallel_mac=peers[b.nodes.ALIASES['gateway-1']]['mac'],parallel_peers=peers))
    seed_id = str(cd)+';'+str(uuid4())
    host = dict(ansible_host=ep.ip,lan_ip=ep.ip,socks_port=ep.port,allow_direct_dns=False,
                wan_ip='10.137.1.2',upstream_gw='10.137.1.1')
    inventory = encode({'all':{'hosts':{b.nodes.PRIMARY:host}}})
    resources = []
    def add(kind,resource_name,indexed=False,**attrs):
        item = {'attributes':attrs}
        if indexed:
            item['index_key'] = b.nodes.PRIMARY
        resources.append(dict(type=kind,name=resource_name,mode='managed',instances=[item]))
    add('libvirt_network','netvm_wan',id=wan,bridge='virbr-netwan',mode='none',dhcp=[],**{'name':b.topology.WAN})
    add('libvirt_domain','freebsd_node',True,id=uid,disk=[dict(volume_id=str(disk))],cloudinit=seed_id,
        network_interface=[dict(mac=macs[0],network_id=str(uuid4()),network_name=b.topology.LAN),
                           dict(mac=macs[1],network_id=wan,network_name=b.topology.WAN)],**{'name':b.nodes.PRIMARY})
    add('libvirt_volume','freebsd_disk',True,id=str(disk),size=8<<30,pool='default',format='qcow2',
        base_volume_id=str(b.locations.FREEBSD_BASE),**{'name':disk.name})
    add('libvirt_cloudinit_disk','freebsd_seed',True,id=seed_id,pool='default',**{'name':cd.name},
        meta_data=encode({'instance-id':b.nodes.PRIMARY+'-01','local-hostname':b.nodes.PRIMARY}).decode(),
        network_config=encode(dict(version=2,ethernets={'vtnet0':{'addresses':[ep.ip+'/24']},
            'vtnet1':{'addresses':['10.137.1.2/24'],'gateway4':'10.137.1.1'}})).decode(),
        user_data=encode(dict(users=[dict(name='root',ssh_authorized_keys=[admin])])).decode())
    add('local_file','ansible_inventory',content=inventory.decode(),content_sha256=sha(inventory))
    data['terraform.tfstate'] = encode(dict(version=4,outputs={},resources=resources,
                                            check_results=[dict(status='pass',objects=[dict(status='pass')])]))
    return data


class Bindings(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected process')))
        build = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for mod in (b,rehearsal_sources):
            self.enterContext(patch.object(mod,'BUILD',build))
        self.snapshot = build/'offline-test'
        self.snapshot.mkdir(mode=0o700)
        self.private = self.snapshot/'private-test'
        self.saved = self.snapshot/'saved'
        self.data = fixture()
        self.publish()
        self.path = build/'active.qcow2'
        write(self.path,b'copy')

    def publish(self):
        local,protected = {},{}
        for key,raw in self.data.items():
            entry = dict(sha256=sha(raw),size=len(raw))
            if key in b.PROTECTED:
                protected[key] = entry
                write(self.private/key,raw)
            else:
                local[key] = dict(entry,stamp=[1,2,len(raw),3,4])
                write(self.saved/key,raw)
        for folder in self.saved.rglob('*'):
            if folder.is_dir():
                folder.chmod(0o700)
        self.saved.chmod(0o700)
        write(self.snapshot/'local.json',encode(local))
        write(self.private/'copy.log',b'copy')
        write(self.private/'manifest.json',encode(dict(directory=self.private.name,files=protected)))
        manifest = self.snapshot/'protected.json'
        if not manifest.exists():
            os.link(self.private/'manifest.json',manifest)

    def test_round_trip_only_identity_changes(self):
        regs = b.load(self.snapshot)
        self.assertEqual(set(regs),set(b.nodes.ROLES.values()))
        before = deepcopy(regs)
        for role,records in regs.items():
            expected = deepcopy(records)
            for record in expected.values():
                if role=='uplink':
                    record['file'] = [self.path.stat().st_dev,self.path.stat().st_ino]
                else:
                    record['inode'] = str(self.path.stat().st_ino)
            self.assertEqual(b.bind(role,records,self.path),expected)
        self.assertEqual(regs,before)
        self.assertEqual(self.path.read_bytes(),b'copy')

    def test_rejects_rehashed_semantic_mismatches(self):
        original = self.data.copy()
        for key,field in [('gateway-1/disk.json','primary_uuid'),('gateway-2/configured.json','inode'),
                          ('gateway-2/image/receipt.json','wan'),('gateway-1/profile.json','token'),
                          ('uplink.json','parallel_peers'),('uplink.json','phase'),('uplink.json','repair'),
                          ('terraform.tfstate','resources')]:
            with self.subTest(key=key,field=field):
                self.data = original.copy()
                self.data[key] = encode(dict(json.loads(original[key]),**{field:'private-marker'}))
                self.publish()
                with self.assertRaises(ValueError) as err:
                    b.load(self.snapshot)
                self.assertNotIn('private-marker',str(err.exception))

    def test_rejects_both_registrations_changed_together(self):
        original = self.data.copy()
        for field in ('lan_peer','wan_peer','receipt','primary_uuid','net_uuid'):
            with self.subTest(field=field):
                item = json.loads(original['gateway-2/disk.json'])
                item[field] = '52:54:00:aa:bb:cc' if 'peer' in field else '0'*64
                for name in ('disk.json','configured.json'):
                    self.data['gateway-2/'+name] = encode(item)
                self.publish()
                with self.assertRaises(ValueError):
                    b.load(self.snapshot)

    def test_unlisted_markers_and_hash_mismatch(self):
        marker = self.saved/'gateway-1'/'pending.json'
        write(marker,b'{}')
        with self.assertRaises(ValueError):
            b.load(self.snapshot)
        marker.unlink()
        disk = self.private/'gateway-2.qcow2'
        disk.write_bytes(b'X'*disk.stat().st_size)
        with self.assertRaises(ValueError):
            b.load(self.snapshot)

    def test_manifest_alias_and_file_boundaries(self):
        link = self.snapshot/'extra'
        for path in (self.snapshot/'protected.json',self.private/'uplink.json',self.path):
            os.link(path,link)
            with self.assertRaises(ValueError):
                b.bind('primary',{},path) if path==self.path else b.load(self.snapshot)
            link.unlink()
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            b.bind('primary',{},self.path)
        self.path.chmod(0o600)
        link.symlink_to(self.path)
        with self.assertRaises(ValueError):
            b.bind('primary',{},link)
        (self.saved/'gateway-2').chmod(0o755)
        with self.assertRaises(ValueError):
            b.load(self.snapshot)
