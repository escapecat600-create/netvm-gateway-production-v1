"""Per-NIC, stateless libvirt bridge filters for the additional gateways."""
from ipaddress import IPv4Address, IPv4Network
import re
from gateway_nodes import ADDITIONAL
from uuid import UUID, uuid5
import xml.etree.ElementTree as ET


_WAN = {node.gateway:node.address for node in ADDITIONAL}
_ZERO = '00:00:00:00:00:00'
_BROADCAST = 'ff:ff:ff:ff:ff:ff'


def _identity(uid, side):
    if type(uid) is not str or type(side) is not str or side not in ('lan','wan'):
        raise ValueError('Недопустимый UUID или интерфейс фильтра шлюза')
    guest = UUID(uid)
    if str(guest)!=uid or not guest.int:
        raise ValueError('Недопустимый UUID или интерфейс фильтра шлюза')
    return uuid5(guest,'netvm-'+side)


def name(uid: str, side: str) -> str:
    return f'netvm-{_identity(uid,side).hex[:16]}-{side}'


def _unicast(value):
    if (type(value) is not str or not re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}',value,re.ASCII)
            or value == _ZERO or int(value[:2],16) & 1):
        raise ValueError('Ожидался индивидуальный MAC-адрес')
    return value.lower()


def specification(uid: str, side: str, ip: str, mac: str, peer_ip: str, peer_mac: str) -> str:
    label = name(uid,side)
    mac, peer_mac = _unicast(mac), _unicast(peer_mac)
    if side=='wan':
        if type(peer_ip) is not str or peer_ip not in _WAN or ip!=_WAN[peer_ip]:
            raise ValueError('Неизвестный сегмент дополнительного шлюза')
        peer,prefix = peer_ip,30
    else:
        peer,prefix = '10.137.0.2',24
    subnet = IPv4Network((peer,prefix),strict=False)
    if (mac == peer_mac or type(peer_ip) is not str or peer_ip != peer or type(ip) is not str
            or ip == peer_ip or IPv4Address(ip) not in subnet.hosts()):
        raise ValueError('Проверьте адреса узла и его соседа на '+side)
    root = ET.Element('filter',name=label,chain='root')
    ET.SubElement(root,'uuid').text = str(_identity(uid,side))

    def rule(action, direction, protocol=None, **attrs):
        entry = ET.SubElement(root,'rule',action=action,direction=direction,
                              priority=str(10*len(root)),statematch='false')
        if protocol:
            ET.SubElement(entry,protocol,attrs)

    # Libvirt directions are relative to the guest. Keep all matches at L2
    # (ip, arp), without implicit reverse rules or an IP-only fallback.
    for direction,src,smac,dst,dmac in (
            ('out',ip,mac,peer_ip,peer_mac), ('in',peer_ip,peer_mac,ip,mac)):
        if side=='wan':
            field = 'dst' if direction=='out' else 'src'
            rule('drop',direction,'ip',**{field+'ipaddr':str(subnet.network_address),field+'ipmask':str(prefix)})
            addresses = {'srcipaddr':ip} if direction=='out' else {'dstipaddr':ip}
        else:
            addresses = {'srcipaddr':src,'dstipaddr':dst}
        rule('accept',direction,'ip',srcmacaddr=smac,dstmacaddr=dmac,**addresses)

        payload = dict(srcmacaddr=smac,arpsrcmacaddr=smac,arpsrcipaddr=src,
                       arpdstipaddr=dst,hwtype='1',protocoltype='0x0800')
        # A first query can have a zero or broadcast ARP target (arping).
        # Neighbour refreshes can be unicast. Replies must always be unicast.
        for ether,target in ((_BROADCAST,_ZERO),(_BROADCAST,_BROADCAST),(_BROADCAST,dmac),
                             (dmac,_ZERO),(dmac,dmac)):
            rule('accept',direction,'arp',opcode='1',dstmacaddr=ether,arpdstmacaddr=target,**payload)
        rule('accept',direction,'arp',opcode='2',dstmacaddr=dmac,arpdstmacaddr=dmac,**payload)
    rule('drop','inout')
    return ET.tostring(root,encoding='unicode')


def _canonical(xml):
    if not isinstance(xml,(str,bytes)) or len(xml)>65536:
        raise ValueError('Неверный размер XML фильтра')
    if isinstance(xml,bytes):
        xml = xml.decode('utf-8')
    if '<!' in xml:
        raise ValueError('Недопустимая декларация в XML фильтра')
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise ValueError('Повреждён XML фильтра') from error
    if root.tag!='filter' or root.find('*/*/*') is not None:
        raise ValueError('Ожидался nwfilter')
    root.attrib.setdefault('chain','root')
    root.attrib.setdefault('priority','0')
    for node in root.iter():
        node.text = (node.text or '').strip()
        node.tail = (node.tail or '').strip()
        attrs = node.attrib
        if node.tag=='rule' and attrs.get('statematch','').lower() in ('0','false'):
            attrs['statematch'] = 'false'
        if node.tag in ('ip','arp'):
            attrs.setdefault('match','yes')
            for key,value in attrs.items():
                if key.endswith('macaddr'):
                    attrs[key] = value.lower()
                elif key in ('hwtype','protocoltype','opcode'):
                    value = {'request':'1','reply':'2'}.get(value.lower(),value) if key=='opcode' else value
                    if not re.fullmatch(r'(?:[0-9]+|0[xX][0-9a-fA-F]+)',value):
                        raise ValueError('Некорректный тип ARP')
                    attrs[key] = str(int(value,16 if value.lower().startswith('0x') else 10))
                elif key in ('srcipmask','dstipmask') and value=='255.255.255.252':
                    attrs[key] = '30'
        if len(node.attrib)>1:
            node.attrib = dict(sorted(node.attrib.items()))
    return ET.tostring(root,encoding='unicode')


def verify(xml: str, expected_xml: str) -> None:
    """Compare dumpxml with a trusted specification, including rule order and UUID."""
    if _canonical(xml)!=_canonical(expected_xml):
        raise ValueError('Правила nwfilter не совпадают с проверенной конфигурацией шлюза')
