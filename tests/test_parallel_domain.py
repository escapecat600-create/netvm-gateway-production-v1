"""Model libvirt runtime in a temporary directory. Never connect to a hypervisor."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID, uuid5
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_domain as runtime
from parallel_profile import OPENBSD as p
import register_sys_net
import topology


UID = 'de7e2a35-914c-4939-a19d-f99b87583851'
NET = 'de7e2a35-914c-4939-a19d-f99b87583852'
PRIMARY = 'de7e2a35-914c-4939-a19d-f99b87583853'
PROFILE = dict(uuid=UID,ip='10.137.0.35',port=2048)
BIND = dict(net_uuid=NET,primary_uuid=PRIMARY,lan_peer='52:54:00:11:22:33',wan_peer=p.mac(UID,'alpine'))
ALPINE = f'''<domain type="kvm"><name>sys-net</name><uuid>{NET}</uuid><devices>
<interface type="network"><mac address="52:54:00:01:02:03"/>
<source network="netvm-wan"/><model type="virtio"/></interface></devices></domain>'''
LAN = '<network><name>netvm-isolated</name><bridge name="virbr-netvm"/><ip address="10.137.0.2" prefix="24"/></network>'


def plugged(nic, tap):
    source = nic.find('source')
    source.set('bridge',runtime.BRIDGES[source.get('network')])
    source.set('portid',str(uuid5(UUID(UID),tap)))
    ET.SubElement(nic,'target',dev=tap)
    return nic


def guest():
    root = ET.fromstring(runtime._guest_xml(PROFILE))
    for i,nic in enumerate(root.findall('devices/interface')):
        plugged(nic,'vnet'+str(i+3))
    return root


def alpine():
    root = ET.fromstring(ALPINE)
    nic = root.find('devices/interface')
    nic.find('source').set('bridge','virbr-netwan')
    ET.SubElement(nic,'target',dev='vnet1')
    return root


class Members(unittest.TestCase):
    def test_registered_guest_and_exact_bridge_ports_only(self):
        sysfs = Path(self.enterContext(tempfile.TemporaryDirectory()))
        running = alpine()
        running.find('devices').append(plugged(runtime._interface(PROFILE,'alpine'),'vnet2'))
        primary = ET.fromstring(f'<domain><name>sys-firewall</name><uuid>{PRIMARY}</uuid><devices/></domain>')
        for network,tap in ((runtime.LAN,'vnet0'),('netvm-wan','vnet5')):
            nic = ET.SubElement(primary.find('devices'),'interface',type='network')
            ET.SubElement(nic,'source',network=network)
            ET.SubElement(nic,'model',type='virtio')
            if network=='netvm-wan':
                nic.find('source').set('bridge','virbr-netwan')
                ET.SubElement(nic,'target',dev=tap)
            else:
                plugged(nic,tap)
        roots = {'sys-net':running,'sys-firewall':primary,p.NAME:guest()}
        for root in roots.values():
            for nic in root.findall('devices/interface'):
                bridge = sysfs/nic.find('source').get('bridge')/'brif'
                bridge.mkdir(parents=True,exist_ok=True)
                (bridge/nic.find('target').get('dev')).touch()
        def fake(action,name):
            return 'running' if action=='domstate' else ET.tostring(roots[name],encoding='unicode')
        check = topology.check_members
        self.enterContext(patch.object(topology,'virsh',side_effect=fake))
        self.enterContext(patch.object(topology,'check_members',
                          side_effect=lambda xml,**kw:check(xml,sysfs,**kw)))
        self.enterContext(patch.object(p,'load',return_value=PROFILE))
        self.enterContext(patch.object(p,'binding',return_value=BIND))
        self.assertEqual(topology.live_members(complete=True),{'sys-net':NET,'sys-firewall':PRIMARY})
        stray = sysfs/p.BRIDGE/'brif/vnet6'
        stray.touch()
        with self.assertRaises(ValueError):
            topology.live_members(complete=True)
        stray.unlink()
        roots[p.NAME].find('devices/interface/filterref').set('filter','other')
        with self.assertRaises(ValueError):
            topology.live_members(complete=True)


class Xml(unittest.TestCase):
    def test_nodes_keep_acpi_shutdown_without_advertising_s3_s4(self):
        definitions = {'uplink':register_sys_net.xml_for('0000:03:00.2',NET)}
        for node in runtime.profiles.NODES.values():
            definitions[node.node.role] = runtime._guest_xml(dict(PROFILE,**node.metadata()))
        for role,xml in definitions.items():
            with self.subTest(role=role):
                root = ET.fromstring(xml)
                self.assertIsNotNone(root.find('features/acpi'))
                self.assertCountEqual([(mode.tag,mode.get('enabled')) for mode in root.findall('pm/*')],
                                      [('suspend-to-mem','no'),('suspend-to-disk','no')])
                topology.check_guest_power(root)

    def test_persistent_nodes_detect_explicit_guest_sleep_and_accept_legacy_xml(self):
        bdf = '0000:03:00.2'
        primary = ET.fromstring('<domain><name>sys-firewall</name><devices/></domain>')
        for link in (topology.LAN,topology.WAN):
            nic = ET.SubElement(primary.find('devices'),'interface',type='network')
            ET.SubElement(nic,'source',network=link)
            ET.SubElement(nic,'model',type='virtio')
        uplink = ET.fromstring(register_sys_net.xml_for(bdf,NET))
        uplink.remove(uplink.find('pm'))
        for root in (primary,uplink):
            name = root.findtext('name')
            topology.domain(ET.tostring(root),name,bdf)
            pm = ET.SubElement(root,'pm')
            for mode,state in (('suspend-to-mem','S3'),('suspend-to-disk','S4')):
                entry = ET.SubElement(pm,mode,enabled='yes')
                with self.subTest(name=name,mode=mode),self.assertRaisesRegex(ValueError,state):
                    topology.domain(ET.tostring(root),name,bdf)
                entry.set('enabled','no')
            topology.domain(ET.tostring(root),name,bdf)

    @unittest.skipUnless(shutil.which('virt-xml-validate') and shutil.which('xmllint'),'libvirt schema tools')
    def test_libvirt_schema(self):
        sysnet = ET.fromstring(ALPINE)
        sysnet.find('devices').append(runtime._interface(PROFILE,'alpine'))
        ET.SubElement(sysnet,'memory',unit='MiB').text = '384'
        ET.SubElement(ET.SubElement(sysnet,'os'),'type').text = 'hvm'
        for kind,xml in [('network',runtime._network_xml(PROFILE)),
                         ('domain',runtime._guest_xml(PROFILE)),('domain',ET.tostring(sysnet,encoding='unicode'))]:
            result = subprocess.run(['virt-xml-validate','-',kind],input=xml,text=True,
                                    capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_guest_requires_exact_networks_disk_and_filters(self):
        root = guest()
        nics = runtime.guest(root,PROFILE,BIND)
        self.assertEqual([n.find('source').get('network') for n in nics],['netvm-isolated',p.LINK])
        for path,attribute,value in [('devices/disk/source','file','/tmp/foreign'),
                                     ('devices/interface/source','network',p.LINK),
                                     ('devices/interface/source','bridge',p.BRIDGE),
                                     ('devices/interface/mac','address',BIND['wan_peer']),
                                     ('devices/interface/target','dev','vnet4'),
                                     ('devices/interface/filterref','filter','foreign')]:
            root = guest()
            root.find(path).set(attribute,value)
            with self.subTest(path=path),self.assertRaises(ValueError):
                runtime.guest(root,PROFILE,BIND)
        for path,tag in [('devices','hostdev'),('devices','interface'),('devices','channel'),
                         ('devices','filesystem'),('devices/disk','readonly'),('devices/disk','dataStore'),
                         ('devices/disk/source','dataStore'),('os','loader'),('os','kernel')]:
            root = guest()
            ET.SubElement(root.find(path),tag)
            with self.subTest(tag=tag),self.assertRaises(ValueError):
                runtime.guest(root,PROFILE,BIND)

    def test_alpine_only_exact_extra_card(self):
        root = alpine()
        self.assertIsNone(runtime.alpine_nic(root,PROFILE,BIND))
        nic = plugged(runtime._interface(PROFILE,'alpine'),'vnet2')
        root.find('devices').append(nic)
        self.assertIs(runtime.alpine_nic(root,PROFILE,BIND),nic)
        with self.assertRaises(ValueError):
            runtime.alpine_nic(root,PROFILE,dict(BIND,net_uuid=PRIMARY))
        for item,field in [('alias','name'),('model','type'),('mac','address'),('source','bridge'),('source','network')]:
            old = nic.find(item).get(field)
            nic.find(item).set(field,'foreign')
            with self.subTest(field=field),self.assertRaises(ValueError):
                runtime.alpine_nic(root,PROFILE,BIND)
            nic.find(item).set(field,old)
        ET.SubElement(nic,'link',state='down')
        with self.assertRaises(ValueError):
            runtime.alpine_nic(root,PROFILE,BIND)


class Runtime(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(runtime,'SYS_NET',folder))
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected command')))
        self.virsh = self.enterContext(patch.object(runtime,'virsh',side_effect=self.command))
        self.enterContext(patch.object(runtime.time,'sleep'))
        self.enterContext(patch.object(p,'binding',return_value=BIND))
        self.members = folder/p.BRIDGE/'brif'
        self.netid = runtime.network_id(UID)
        self.link = self.domain = None
        self.sysnet = alpine()
        self.saved = ALPINE
        self.filters = {}
        self.mutations = []
        self.transient = True
        self.shutdown_ack = True
        self.binding_uid = UID

    def command(self,command,*args):
        dump = lambda root: ET.tostring(root,encoding='unicode')
        if command in ('list','net-list'):
            net = command=='net-list'
            entry = self.link if net else self.domain
            keys = [] if net or '--transient' in args else [(NET,'sys-net')]
            if entry is not None and '--persistent' not in args and (self.transient or '--transient' not in args):
                keys.append((entry.findtext('uuid'),entry.findtext('name')))
            if '--inactive' in args:
                return ''
            return '\n'.join(k[0 if '--uuid' in args else 1] for k in keys)
        if command=='net-uuid':
            return self.link.findtext('uuid')
        if command=='domuuid':
            return NET if args[0]=='sys-net' else self.domain.findtext('uuid')
        if command=='net-dumpxml':
            return LAN if args[0]=='netvm-isolated' else dump(self.link)
        if command=='dumpxml':
            if args[0]==NET:
                return self.saved if '--inactive' in args else dump(self.sysnet)
            return dump(self.domain)
        if command=='net-port-list':
            return '\n'.join(n.get('portid') for r in (self.sysnet,self.domain) if r is not None
                            for n in r.findall(f'devices/interface/source[@network="{p.LINK}"]'))
        if command=='nwfilter-list':
            return 'UUID Name\n-------------------\n'+'\n'.join(
                f'{root.findtext("uuid")} {name}' for name,root in self.filters.items())
        if command=='nwfilter-dumpxml':
            return dump(self.filters[args[0]])
        if command=='nwfilter-binding-dumpxml':
            tap = args[0]
            nic, = [n for n in self.domain.findall('devices/interface') if n.find('target').get('dev')==tap]
            mac = nic.find('mac').get('address')
            ref = nic.find('filterref').get('filter')
            return (f'<filterbinding><owner><name>{p.NAME}</name><uuid>{self.binding_uid}</uuid></owner>'
                    f'<portdev name="{tap}"/><mac address="{mac}"/><filterref filter="{ref}">'
                    f'<parameter name="MAC" value="{mac}"/></filterref></filterbinding>')
        self.mutations.append(command)
        if command in ('net-create','nwfilter-define','create'):
            self.assertEqual(args[1:],('--validate',))
            root = ET.parse(args[0]).getroot()
            if command=='net-create':
                self.link = root
                self.members.mkdir(parents=True)
            elif command=='nwfilter-define':
                self.filters[root.get('name')] = root
            else:
                self.assertEqual(dump(root),dump(ET.fromstring(runtime._guest_xml(PROFILE))))
                self.domain = guest()
                (self.members/'vnet4').touch()
        elif command=='attach-device':
            self.assertEqual((args[0],args[2:]),(NET,('--live',)))
            self.sysnet.find('devices').append(plugged(ET.parse(args[1]).getroot(),'vnet2'))
            (self.members/'vnet2').touch()
        elif command=='shutdown':
            self.assertEqual(args,(UID,'--mode','acpi'))
            if self.shutdown_ack:
                self.domain = None
                (self.members/'vnet4').unlink()
        elif command=='detach-device-alias':
            self.assertEqual(args,(NET,runtime.ALIAS,'--live'))
            self.sysnet.find('devices').remove(self.sysnet.findall('devices/interface')[1])
            (self.members/'vnet2').unlink()
        elif command=='net-destroy':
            self.assertEqual(args,(self.netid,))
            self.members.rmdir()
            self.members.parent.rmdir()
            self.link = None
        else:
            self.fail(command)
        return ''

    def start(self):
        runtime.ensure_link(PROFILE)
        runtime.attach(PROFILE,NET)
        self.assertEqual(runtime.create(PROFILE,BIND),'vnet3')

    def stop(self):
        runtime.shutdown(PROFILE)
        runtime.detach(PROFILE,NET)
        runtime.remove_link(PROFILE)

    def test_idempotent_lifecycle_preserves_filters_and_alpine(self):
        self.start()
        self.start()
        self.stop()
        self.stop()
        self.start()
        self.assertEqual(self.saved,ALPINE)
        self.assertEqual(self.mutations,['net-create','attach-device','nwfilter-define','nwfilter-define',
                                         'create','shutdown','detach-device-alias','net-destroy',
                                         'net-create','attach-device','create'])

    def test_power_policy_violation_allows_only_verified_shutdown(self):
        self.start()
        self.domain.find('pm/suspend-to-mem').set('enabled','yes')
        with self.assertRaisesRegex(ValueError,'S3'):
            runtime.verify_filters(PROFILE,BIND)
        source = self.domain.find('devices/disk/source')
        disk = source.get('file')
        source.set('file','/tmp/other.qcow2')
        with self.assertRaises(ValueError):
            runtime.shutdown(PROFILE)
        self.assertNotIn('shutdown',self.mutations)
        source.set('file',disk)
        self.stop()
        self.assertEqual(self.mutations.count('shutdown'),1)

    def test_read_only_probes(self):
        def probes():
            return runtime.present(PROFILE),runtime.linked(PROFILE),runtime.attached(PROFILE,NET)
        self.assertEqual(probes(),(False,False,False))
        self.assertEqual(self.mutations,[])
        self.start()
        before = list(self.mutations)
        self.assertEqual(probes(),(True,True,True))
        with self.assertRaises(ValueError):
            runtime.attached(PROFILE,PRIMARY)
        self.assertEqual(self.mutations,before)

    def test_reject_foreign_persistent_or_addressed_network(self):
        runtime.ensure_link(PROFILE)
        self.transient = False
        with self.assertRaises(ValueError):
            runtime.remove_link(PROFILE)
        self.transient = True
        ET.SubElement(self.link,'ip',address='10.137.2.1')
        with self.assertRaises(ValueError):
            runtime.ensure_link(PROFILE)
        self.link.find('uuid').text = PRIMARY
        with self.assertRaises(ValueError):
            runtime.remove_link(PROFILE)
        self.assertEqual(self.mutations,['net-create'])

    def test_no_remove_or_attach_on_foreign_bridge_member(self):
        runtime.ensure_link(PROFILE)
        (self.members/'foreign').touch()
        with self.assertRaises(ValueError):
            runtime.attach(PROFILE,NET)
        with self.assertRaises(ValueError):
            runtime.remove_link(PROFILE)
        self.assertEqual(self.mutations,['net-create'])

    def test_no_redefinition_of_foreign_or_changed_filter(self):
        runtime.ensure_link(PROFILE)
        runtime.attach(PROFILE,NET)
        name,xml = runtime._filters(PROFILE,BIND)[1]
        self.filters[name] = ET.fromstring(xml)
        self.filters[name].find('rule').set('action','accept')
        with self.assertRaises(ValueError):
            runtime.create(PROFILE,BIND)
        self.filters[name].find('uuid').text = PRIMARY
        with self.assertRaises(ValueError):
            runtime.create(PROFILE,BIND)
        self.assertEqual(self.mutations,['net-create','attach-device'])

    def test_refuse_wrong_active_binding_or_replaced_guest(self):
        self.start()
        before = list(self.mutations)
        self.binding_uid = PRIMARY
        with self.assertRaises(ValueError):
            runtime.verify_filters(PROFILE,BIND)
        self.domain.find('uuid').text = PRIMARY
        with self.assertRaises(ValueError):
            runtime.shutdown(PROFILE)
        with self.assertRaises(ValueError):
            runtime.detach(PROFILE,NET)
        self.assertEqual(self.mutations,before)

    def test_shutdown_timeout_preserves_guest_bridge_and_alpine(self):
        self.start()
        self.shutdown_ack = False
        with patch.object(runtime.time,'monotonic',side_effect=[0,95]),self.assertRaises(ValueError):
            runtime.shutdown(PROFILE)
        with self.assertRaises(ValueError):
            runtime.detach(PROFILE,NET)
        with self.assertRaises(ValueError):
            runtime.remove_link(PROFILE)
        self.assertEqual(self.mutations[-1],'shutdown')
