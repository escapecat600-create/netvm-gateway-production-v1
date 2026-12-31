"""Both transient gateway links under real XML validators and a synthetic sysfs."""
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_domain as runtime
import parallel_filter as filters
from parallel_profile import OPENBSD, NETBSD
import register_sys_net
import test_parallel_domain as old
import topology
import transition

BDF = '0000:03:00.2'
PRIMARY = {'sys-net':old.NET,'sys-firewall':old.PRIMARY}
PROFILE = {OPENBSD:old.PROFILE,NETBSD:dict(NETBSD.metadata(),uuid='a71d0fc5-a891-47f4-8386-5f2a59f66f2e',
                                          ip='10.137.0.66',port=31050)}
BIND = {p:dict(old.BIND,wan_peer=p.mac(data['uuid'],'alpine')) for p,data in PROFILE.items()}
TAPS = {OPENBSD:('vnet3','vnet4','vnet2'),NETBSD:('vnet6','vnet7','vnet8')}


def text(root):
    return ET.tostring(root,encoding='unicode')


def guest(node):
    root = ET.fromstring(runtime._guest_xml(PROFILE[node]))
    for nic,tap in zip(root.findall('devices/interface'),TAPS[node][:2],strict=True):
        old.plugged(nic,tap)
    return root


def alpine(*order):
    root = ET.fromstring(register_sys_net.xml_for(BDF,old.NET))
    devices = root.find('devices')
    devices.remove(devices.find('interface'))
    devices.append(old.alpine().find('devices/interface'))
    for p in order:
        devices.append(old.plugged(runtime._interface(PROFILE[p],'alpine'),TAPS[p][2]))
    return root


def primary():
    root = ET.fromstring(f'<domain><name>sys-firewall</name><uuid>{old.PRIMARY}</uuid><devices/></domain>')
    for network,bridge,tap in ((topology.LAN,'virbr-netvm','vnet0'),(topology.WAN,'virbr-netwan','vnet5')):
        nic = ET.SubElement(root.find('devices'),'interface',type='network')
        ET.SubElement(nic,'source',network=network,bridge=bridge)
        ET.SubElement(nic,'model',type='virtio')
        ET.SubElement(nic,'target',dev=tap)
    return root


class Isolated(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected command')))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(runtime,'SYS_NET',self.folder))
        for node in PROFILE:
            self.enterContext(patch.object(node,'load',return_value=PROFILE[node]))
            self.enterContext(patch.object(node,'binding',return_value=BIND[node]))


class Members(Isolated):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(topology,'virsh',side_effect=self.virsh))
        check = topology.check_members
        self.enterContext(patch.object(topology,'check_members',
                         side_effect=lambda xml,**kw:check(xml,self.sysfs,**kw)))
        self.states = {}

    def virsh(self,command,name):
        if command=='domstate':
            return self.states.get(name,'running')
        self.assertEqual(command,'dumpxml')
        return text(self.roots[name])

    def configure(self,*order):
        self.sysfs = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.folder)))
        self.roots = {'sys-net':alpine(*order),'sys-firewall':primary(),**{p.NAME:guest(p) for p in order}}
        for root in self.roots.values():
            for nic in root.findall('devices/interface'):
                bridge = self.sysfs/nic.find('source').get('bridge')/'brif'
                bridge.mkdir(parents=True,exist_ok=True)
                (bridge/nic.find('target').get('dev')).touch()

    def verify(self):
        return topology.live_members(complete=True,expected=PRIMARY)

    def test_primary_identity_unchanged_with_either_or_both_extra_guests(self):
        for order in ((),(OPENBSD,),(NETBSD,),(OPENBSD,NETBSD),(NETBSD,OPENBSD)):
            with self.subTest(order=[p.NAME for p in order]):
                self.configure(*order)
                root = self.roots['sys-net']
                topology.domain(text(root),'sys-net',BDF,live=True)
                self.assertEqual(self.verify(),PRIMARY)
                self.assertEqual(tuple(runtime.alpine_peers(root)),tuple(p.LINK for p in order))
                for node in PROFILE:
                    nic = runtime.alpine_nic(root,PROFILE[node],BIND[node])
                    self.assertEqual(nic is not None,node in order)
                if order:
                    with self.assertRaisesRegex(ValueError,'NIC count'):
                        topology.domain(text(root),'sys-net',BDF,live=False)

    def test_bad_card_or_spoofed_alias_never_matches_the_other_node(self):
        self.configure(OPENBSD,NETBSD)
        clean = self.roots['sys-net']
        for field,key,value in (('source','network','foreign'),('source','network',OPENBSD.LINK),
                                ('source','bridge',OPENBSD.BRIDGE),('mac','address',BIND[OPENBSD]['wan_peer']),
                                ('alias','name',OPENBSD.ALIAS),('target','dev',TAPS[OPENBSD][2])):
            root = self.roots['sys-net'] = deepcopy(clean)
            root.findall('devices/interface')[-1].find(field).set(key,value)
            with self.subTest(field=field,key=key),self.assertRaises(ValueError):
                self.verify()
        root = self.roots['sys-net'] = deepcopy(clean)
        ET.SubElement(root.find('devices/disk'),'alias',name=NETBSD.ALIAS)
        with self.assertRaisesRegex(ValueError,'alias'):
            self.verify()
        root = self.roots['sys-net'] = deepcopy(clean)
        root.find('devices').append(deepcopy(root.find('devices/interface')))
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_owner_missing_domain_and_unregistered_taps_refused(self):
        self.configure(NETBSD,OPENBSD)
        for node in PROFILE:
            self.states[node.NAME] = 'shut off'
            with self.assertRaisesRegex(ValueError,node.NAME):
                self.verify()
            self.states.clear()
            for field in ('net_uuid','primary_uuid','wan_peer'):
                with patch.object(node,'binding',return_value=dict(BIND[node],**{field:'wrong'})), \
                        self.subTest(field=field,node=node.NAME),self.assertRaises(ValueError):
                    self.verify()
            stray = self.sysfs/node.BRIDGE/'brif'/'foreign'
            stray.touch()
            with self.assertRaisesRegex(ValueError,node.BRIDGE):
                self.verify()
            stray.unlink()
        self.roots[NETBSD.NAME].find('devices/interface/filterref').set('filter','foreign')
        with self.assertRaises(ValueError):
            self.verify()

    def test_blind_host_rejects_lone_netbsd_bridge_before_host_checks(self):
        with patch.object(transition.os.path,'lexists',side_effect=lambda path:
                          str(path)=='/sys/class/net/'+NETBSD.BRIDGE), \
                patch.object(transition.shutil,'which') as tools,patch.object(transition,'verify') as verify:
            with self.assertRaisesRegex(ValueError,'parallel stop --node sys-netbsd'):
                transition.prepare({},None)
        tools.assert_not_called()
        verify.assert_not_called()


class Hotplug(Isolated):
    """Model incremental live-only attach and detach with the other link active."""
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(runtime,'virsh',side_effect=self.virsh))
        self.enterContext(patch.object(runtime,'present',return_value=False))
        self.enterContext(patch.object(runtime,'linked',return_value=True))
        self.saved = register_sys_net.xml_for(BDF,old.NET)
        self.lose_neighbor = False

    def choose(self,node,other):
        self.node,self.other = node,other
        self.active = alpine(other)
        self.member = self.folder/node.BRIDGE/'brif'/TAPS[node][2]
        self.member.parent.mkdir(parents=True,exist_ok=True)
        self.mutations = []

    def virsh(self,command,*args):
        p = self.node
        if command=='domuuid':
            self.assertEqual(args,('sys-net',))
            return old.NET
        if command=='list':
            return '' if '--inactive' in args else old.NET
        if command=='dumpxml':
            self.assertEqual(args[0],old.NET)
            return self.saved if '--inactive' in args else text(self.active)
        if command in ('net-dumpxml','net-port-list'):
            self.assertEqual(args[0],runtime.network_id(PROFILE[p]['uuid'],p))
            if command=='net-dumpxml':
                return runtime._network_xml(PROFILE[p])
            return '\n'.join(item.get('portid') for item in
                self.active.findall(f'devices/interface/source[@network="{p.LINK}"]'))
        devices = self.active.find('devices')
        if self.lose_neighbor:
            devices.remove(devices.find(f'interface/alias[@name="{self.other.ALIAS}"]/..'))
        if command=='attach-device':
            self.assertEqual((args[0],args[2:]),(old.NET,('--live',)))
            nic = ET.parse(args[1]).getroot()
            self.assertEqual(nic.find('alias').get('name'),p.ALIAS)
            self.assertEqual(nic.find('source').get('network'),p.LINK)
            devices.append(old.plugged(nic,TAPS[p][2]))
            self.member.touch()
        elif command=='detach-device-alias':
            self.assertEqual(args,(old.NET,p.ALIAS,'--live'))
            devices.remove(devices.find(f'interface/alias[@name="{p.ALIAS}"]/..'))
            self.member.unlink()
        else:
            self.fail(f'unexpected virsh command {command}')
        self.mutations.append(command)
        return ''

    def test_repeat_attach_detach_keeps_other_card_and_inactive_xml(self):
        for selected,other in ((OPENBSD,NETBSD),(NETBSD,OPENBSD)):
            self.choose(selected,other)
            initial = text(self.active)
            profile = PROFILE[selected]
            for _ in range(2):
                runtime.attach(profile,old.NET)
                self.assertTrue(runtime.attached(profile,old.NET))
                self.assertIsNotNone(runtime.alpine_nic(self.active,PROFILE[other],BIND[other]))
            for _ in range(2):
                runtime.detach(profile,old.NET)
                self.assertEqual(text(self.active),initial)
            self.assertEqual(self.mutations,['attach-device','detach-device-alias'])
            self.assertEqual(self.saved,register_sys_net.xml_for(BDF,old.NET))

    def test_attach_rejects_simultaneous_loss_of_other_link(self):
        self.choose(NETBSD,OPENBSD)
        self.lose_neighbor = True
        with self.assertRaisesRegex(ValueError,'соседние интерфейсы'):
            runtime.attach(PROFILE[NETBSD],old.NET)

    def test_detach_rejects_simultaneous_loss_of_other_link(self):
        self.choose(OPENBSD,NETBSD)
        runtime.attach(PROFILE[OPENBSD],old.NET)
        self.lose_neighbor = True
        with self.assertRaisesRegex(ValueError,'соседние интерфейсы'):
            runtime.detach(PROFILE[OPENBSD],old.NET)


class ActiveDomains(Isolated):
    def setUp(self):
        super().setUp()
        self.running = {profile['uuid']:guest(node) for node,profile in PROFILE.items()}
        self.specs = {label:xml for p in PROFILE for label,xml in runtime._filters(PROFILE[p],BIND[p])}
        self.enterContext(patch.object(runtime,'virsh',side_effect=self.virsh))
        self.binding_owner = NETBSD
        self.stopped = []

    def virsh(self,command,*args):
        if command=='list':
            field = 'name' if '--name' in args else 'uuid'
            return '\n'.join(root.findtext(field) for root in self.running.values())
        if command=='domuuid':
            return next(uid for uid,root in self.running.items() if root.findtext('name')==args[0])
        if command=='dumpxml':
            return text(self.running[args[0]])
        if command=='nwfilter-dumpxml':
            return self.specs[args[0]]
        if command=='nwfilter-binding-dumpxml':
            tap = args[0]
            root = self.running[PROFILE[NETBSD]['uuid']]
            nic = root.find(f'devices/interface/target[@dev="{tap}"]/..')
            mac = nic.find('mac').get('address')
            bridge = nic.find('source').get('bridge')
            label = nic.find('filterref').get('filter')
            name,uid = self.binding_owner.NAME,PROFILE[self.binding_owner]['uuid']
            return (f'<filterbinding><owner><name>{name}</name><uuid>{uid}</uuid></owner>'
                    f'<portdev name="{tap}"/><linkdev name="{bridge}"/><mac address="{mac}"/>'
                    f'<filterref filter="{label}"><parameter name="MAC" value="{mac}"/></filterref></filterbinding>')
        if command=='shutdown':
            self.assertEqual(args[1:],('--mode','acpi'))
            self.stopped.append(self.running.pop(args[0]).findtext('name'))
            return ''
        self.fail(f'unexpected virsh command {command}')

    def test_on_wire_bindings_must_belong_to_netbsd(self):
        profile,binding = PROFILE[NETBSD],BIND[NETBSD]
        self.assertEqual(len(runtime.verify_filters(profile,binding)),2)
        self.binding_owner = OPENBSD
        with self.assertRaisesRegex(ValueError,'привязка фильтра'):
            runtime.verify_filters(profile,binding)
        self.binding_owner = NETBSD
        self.specs[filters.name(profile['uuid'],'wan')] = self.specs[filters.name(old.UID,'wan')]
        with self.assertRaisesRegex(ValueError,'nwfilter'):
            runtime.verify_filters(profile,binding)
        self.assertFalse(self.stopped)

    def test_acpi_shutdown_only_stops_verified_selected_uuid(self):
        before = text(self.running[old.UID])
        runtime.shutdown(PROFILE[NETBSD])
        runtime.shutdown(PROFILE[NETBSD])
        self.assertEqual(self.stopped,[NETBSD.NAME])
        self.assertEqual(text(self.running[old.UID]),before)
        self.assertTrue(runtime.present(PROFILE[OPENBSD]))
        self.running[old.UID].find('devices/disk/source').set('file',str(NETBSD.DISK))
        with self.assertRaisesRegex(ValueError,'диск'):
            runtime.shutdown(PROFILE[OPENBSD])
        self.assertEqual(self.stopped,[NETBSD.NAME])


class Xml(unittest.TestCase):
    @unittest.skipUnless(shutil.which('virt-xml-validate') and shutil.which('xmllint'),'libvirt schema tools')
    def test_netbsd_and_three_card_alpine_against_installed_libvirt_schemas(self):
        profile = PROFILE[NETBSD]
        specs = [('network',runtime._network_xml(profile)),('domain',runtime._guest_xml(profile)),
                 ('domain',text(alpine(OPENBSD,NETBSD)))]
        specs.extend(('nwfilter',xml) for _,xml in runtime._filters(profile,BIND[NETBSD]))
        for schema,xml in specs:
            result = subprocess.run(['virt-xml-validate','-',schema],input=xml,capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_distinct_l2_network_disk_and_filter_ownership(self):
        profile,binding = PROFILE[NETBSD],BIND[NETBSD]
        link = ET.fromstring(runtime._network_xml(profile))
        runtime.network(link,profile)
        self.assertEqual(link.findtext('name'),'netvm-netbsd-wan')
        self.assertEqual(link.find('bridge').get('name'),'virbr-netnbs')
        self.assertIsNone(link.find('ip'))
        self.assertIsNone(link.find('forward'))
        with self.assertRaises(ValueError):
            runtime.network(link,PROFILE[OPENBSD])
        ET.SubElement(link,'ip',address='10.137.3.1')
        with self.assertRaises(ValueError):
            runtime.network(link,profile)
        live = guest(NETBSD)
        runtime.guest(live,profile,binding)
        self.assertEqual(live.find('devices/disk/source').get('file'),str(NETBSD.DISK))
        live.find('devices/disk/source').set('file',str(OPENBSD.DISK))
        with self.assertRaises(ValueError):
            runtime.guest(live,profile,binding)
        open_ = dict(runtime._filters(PROFILE[OPENBSD],BIND[OPENBSD]))
        net = dict(runtime._filters(profile,binding))
        self.assertTrue(open_.keys().isdisjoint(net))
        _,wan = runtime._filters(profile,binding)[1]
        filters.verify(wan,wan)
        self.assertNotIn('10.137.2.',wan)
        self.assertNotIn(BIND[OPENBSD]['wan_peer'],wan)
        self.assertIn('10.137.3.2',wan)
        self.assertIn('10.137.3.1',wan)
        self.assertIn(binding['wan_peer'],wan)
        with self.assertRaises(ValueError):
            filters.verify(wan.replace('10.137.3.1','10.137.2.1'),wan)
        with self.assertRaises(ValueError):
            filters.specification(profile['uuid'],'wan',NETBSD.WAN,NETBSD.mac(profile['uuid'],'wan'),
                                  OPENBSD.GATEWAY,binding['wan_peer'])
