"""Pure XML checks for the parallel guest. No connection to libvirt."""
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_filter as filters


UID = 'de7e2a35-914c-4939-a19d-f99b87583851'
OTHER = 'de7e2a35-914c-4939-a19d-f99b87583852'
MAC, PEER, FOREIGN = '52:54:00:ab:cd:ef','52:54:00:11:22:33','52:54:00:66:77:88'
LINKS = {'lan':('10.137.0.99','10.137.0.2'), 'wan':('10.137.2.2','10.137.2.1')}
ZERO, BROADCAST = '00:00:00:00:00:00','ff:ff:ff:ff:ff:ff'


def spec(side):
    ip, peer = LINKS[side]
    return filters.specification(UID,side,ip,MAC,peer,PEER)


def allowed(side,direction,protocol,**fields):
    """First matching rule for the simple subset emitted by the generator."""
    for rule in ET.fromstring(spec(side)).findall('rule'):
        if rule.get('direction') not in ('inout',direction):
            continue
        if len(rule):
            if rule[0].tag!=protocol:
                continue
            attrs = dict(rule[0].attrib)
            for prefix in ('src','dst'):
                mask = attrs.pop(prefix+'ipmask',None)
                key = prefix+'ipaddr'
                if mask and IPv4Address(fields[key]) in IPv4Network(attrs[key]+'/'+mask):
                    attrs[key] = fields[key]
                elif mask:
                    break
            if not attrs.items() <= fields.items():
                continue
        return rule.get('action')=='accept'
    raise AssertionError('missing final drop')


class ParallelFilter(unittest.TestCase):
    @unittest.skipUnless(shutil.which('virt-xml-validate') and shutil.which('xmllint'),'libvirt schema tools')
    def test_installed_nwfilter_rng(self):
        for side in LINKS:
            with self.subTest(side=side):
                result = subprocess.run(['virt-xml-validate','-','nwfilter'],input=spec(side),
                                        capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr)

    def test_identity_and_strict_inputs(self):
        names = {filters.name(uid,side) for uid in (UID,OTHER) for side in LINKS}
        self.assertEqual(len(names),4)
        self.assertTrue(all(len(item)<=28 for item in names))
        self.assertNotEqual(ET.fromstring(spec('lan')).findtext('uuid'),
                            ET.fromstring(spec('wan')).findtext('uuid'))
        for uid,side in [(None,'lan'),(UID.upper(),'lan'),(UID.replace('-',''),'lan'),
                         (UID,'out'),(UID,[]),('00000000-0000-0000-0000-000000000000','wan')]:
            with self.assertRaises(ValueError):
                filters.name(uid,side)
        for side,(ip,peer) in LINKS.items():
            for key,invalid in [('ip',peer),('ip','10.137.1.3'),('ip',1234),('ip','10.137.2.3'),
                                ('peer_ip',ip),('peer_ip','10.137.1.1'),('mac',PEER.upper()),('mac',ZERO),
                                ('mac',BROADCAST),('peer_mac','01:23:45:67:89:ab'),('peer_mac',None),
                                ('mac','52:54:00:ab:cd:ef" match="no')]:
                values = dict(ip=ip,peer_ip=peer,mac=MAC,peer_mac=PEER)
                values[key] = invalid
                with self.subTest(side=side,key=key,invalid=invalid), self.assertRaises(ValueError):
                    filters.specification(UID,side,**values)

    def test_explicit_stateless_l2_rules_and_final_drop(self):
        for side in LINKS:
            root = ET.fromstring(spec(side))
            self.assertEqual(root.attrib,dict(chain='root',name=filters.name(UID,side)))
            self.assertEqual(len(root),1+len(root.findall('rule')))
            rules = root.findall('rule')
            priorities = [int(rule.get('priority')) for rule in rules]
            self.assertEqual(priorities,sorted(set(priorities)))
            self.assertTrue(all(rule.get('statematch')=='false' for rule in rules))
            self.assertTrue(all(len(rule)==1 and rule[0].tag in ('ip','arp') for rule in rules[:-1]))
            self.assertEqual((rules[-1].get('action'),rules[-1].get('direction'),len(rules[-1])),
                             ('drop','inout',0))
            for protocol in ('ipv6','vlan','rarp','stp','mac'):
                for direction in ('in','out'):
                    self.assertFalse(allowed(side,direction,protocol))

    def test_ipv4_lan_and_wan_transit(self):
        for side,(ip,peer) in LINKS.items():
            for direction in ('out','in'):
                src,dst = ('src','dst') if direction=='out' else ('dst','src')
                frame = {src+'ipaddr':ip,src+'macaddr':MAC,dst+'macaddr':PEER,
                         dst+'ipaddr':peer if side=='lan' else '198.51.100.40'}
                self.assertTrue(allowed(side,direction,'ip',**frame))
                for field,value in ((src+'ipaddr','10.137.0.42'),(src+'macaddr',FOREIGN),
                                    (dst+'macaddr',FOREIGN),(dst+'macaddr',BROADCAST)):
                    self.assertFalse(allowed(side,direction,'ip',**{**frame,field:value}))
                denied = ['10.137.0.50','198.51.100.40'] if side=='lan' else [
                    '10.137.2.0','10.137.2.1','10.137.2.2','10.137.2.3']
                for address in denied:
                    self.assertFalse(allowed(side,direction,'ip',**{**frame,dst+'ipaddr':address}))

    def test_arp_peers_and_sender_integrity(self):
        for side,(ip,peer) in LINKS.items():
            for direction,src,smac,dst,dmac in [('out',ip,MAC,peer,PEER),('in',peer,PEER,ip,MAC)]:
                for operation,ether,target in [('1',BROADCAST,ZERO),('1',BROADCAST,BROADCAST),
                                               ('1',dmac,ZERO),('1',dmac,dmac),('2',dmac,dmac)]:
                    frame = dict(srcmacaddr=smac,dstmacaddr=ether,arpsrcmacaddr=smac,
                                 arpdstmacaddr=target,arpsrcipaddr=src,arpdstipaddr=dst,
                                 opcode=operation,hwtype='1',protocoltype='0x0800')
                    self.assertTrue(allowed(side,direction,'arp',**frame))
                    for field,value in [('srcmacaddr',FOREIGN),('dstmacaddr',FOREIGN),
                                        ('arpsrcmacaddr',FOREIGN),('arpdstmacaddr',FOREIGN),
                                        ('arpsrcipaddr','0.0.0.0'),('arpdstipaddr',src),
                                        ('opcode','3'),('hwtype','2'),('protocoltype','0x86dd')]:
                        self.assertFalse(allowed(side,direction,'arp',**{**frame,field:value}))
                    if operation=='2':
                        self.assertFalse(allowed(side,direction,'arp',**{**frame,'dstmacaddr':BROADCAST}))

    def test_dumpxml_normalizations_and_drift(self):
        expected = spec('wan')
        root = ET.fromstring(expected)
        root.set('priority','0')
        for node in root.iter():
            if node.tag in ('ip','arp'):
                node.set('match','yes')
            for attr,val in node.attrib.items():
                if attr.endswith('macaddr'):
                    node.set(attr,val.upper())
                elif attr=='opcode':
                    node.set(attr,{'1':'Request','2':'Reply'}[val])
                elif attr in ('hwtype','protocoltype'):
                    node.set(attr,'0x1' if attr=='hwtype' else '2048')
                elif attr.endswith('ipmask'):
                    node.set(attr,'255.255.255.252')
                elif attr=='statematch':
                    node.set(attr,'0')
            node.attrib = dict(reversed(list(node.attrib.items())))
        ET.indent(root)
        dump = ET.tostring(root,encoding='unicode')
        self.assertIsNone(filters.verify(dump,expected))
        for before,after in [('action="drop"','action="accept"'),('priority="10"','priority="9"'),
                             ('255.255.255.252','255.255.255.254'),('match="yes"','match="no"'),
                             ('statematch="0"',''),('Request','Reply'),(MAC.upper(),FOREIGN),
                             ('<uuid>','<uuid>0'),('10.137.2.2','10.137.2.1'),
                             ('</filter>','<filterref filter="clean-traffic"/></filter>')]:
            self.assertIn(before,dump)
            with self.subTest(change=before),self.assertRaises(ValueError):
                filters.verify(dump.replace(before,after,1),expected)
        root[1],root[2] = root[2],root[1]
        for invalid in [ET.tostring(root),spec('lan'),'<filter>',None,'<!DOCTYPE filter>'+dump]:
            with self.assertRaises(ValueError):
                filters.verify(invalid,expected)
