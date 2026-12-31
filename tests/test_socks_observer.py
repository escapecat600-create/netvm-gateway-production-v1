"""Synthetic Ethernet frames only. tcpdump reads an in-memory PCAP from stdin."""
from ipaddress import ip_address
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import socks_observer as observer


CLIENT = ('192.0.2.2',50100)
OTHER = (CLIENT[0],50101)
PROXY = ('192.0.2.10',41080)
SECOND = ('192.0.2.11',31080)
OWNERS = {PROXY:'201',SECOND:'202'}
AUTH = b'\x01\x04user\x08testpass'
SYN, FIN, RST = 2, 17, 4


def domain(name=b'Service.TEST',port=443):
    return b'\x05\x01\x00\x03'+bytes([len(name)])+name+struct.pack('!H',port)


def address(ip='198.51.100.7',port=40000,code=0):
    addr = ip_address(ip)
    return bytes([5,code,0,1 if addr.version==4 else 4])+addr.packed+struct.pack('!H',port)


def packet(src=CLIENT,dst=PROXY,data=b'',*,flags=24,seq=100,ack=0,options=False,fragment=0):
    opts = b'\x01'*4 if options else b''
    tcp = struct.pack('!HHIIBBHHH',src[1],dst[1],seq,ack,(5+len(opts)//4)<<4,flags,4096,0,0)+opts+data
    ip = struct.pack('!BBHHHBBH4s4s',0x45+len(opts)//4,0,20+len(opts)+len(tcp),1,fragment,64,6,0,
                     ip_address(src[0]).packed,ip_address(dst[0]).packed)+opts
    return bytes(12)+b'\x08\x00'+ip+tcp


@unittest.skipUnless(shutil.which('tcpdump'),'requires tcpdump for offline BPF verification')
class CaptureFilter(unittest.TestCase):
    def filter(self,packets):
        body = b''.join(struct.pack('<IIII',1,0,len(p),len(p))+p for p in packets)
        pcap = struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+body
        result = subprocess.run(['tcpdump','-nn','-r','-','-w','-',observer.expression(CLIENT[0],OWNERS)],
                                input=pcap,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout[:4],pcap[:4])
        self.assertNotIn(b'testpass',result.stdout)
        return result.stdout[24:]

    def test_only_lifecycle_and_complete_connect_messages(self):
        allowed = [packet(flags=SYN),packet(PROXY,CLIENT,flags=18),packet(flags=FIN),
                   packet(PROXY,CLIENT,flags=RST),packet(data=domain(),options=True),
                   packet(OTHER,SECOND,address('198.51.100.1',80,1)),
                   packet(data=address('2001:db8::1',443,1)),packet(PROXY,CLIENT,address()),
                   packet(SECOND,OTHER,address('2001:db8::2',0,8),options=True)]
        denied = [packet(flags=16),packet(data=b'\x05\x01\x02'),packet(data=AUTH),
                  packet(PROXY,CLIENT,b'\x01\x00'),packet(data=b'GET / HTTP/1.1\r\n'),
                  packet(data=b'example',flags=FIN),packet(data=domain()[:-1]),
                  packet(data=domain()+b'extra'),packet(data=address(code=2)),
                  packet(PROXY,CLIENT,address(code=9)),packet(data=domain(),fragment=0x2000)]
        expected = b''.join(struct.pack('<IIII',1,0,len(p),len(p))+p for p in allowed)
        self.assertEqual(self.filter(allowed+denied),expected)

    def test_both_address_and_port_belong_to_listener(self):
        foreign = ('192.0.2.99',CLIENT[1])
        wrong_port = (PROXY[0],SECOND[1])
        collision = (CLIENT[0],PROXY[1])
        self.assertEqual(self.filter([packet(foreign,PROXY,domain()),packet(CLIENT,wrong_port,domain()),
                                     packet(collision,wrong_port,flags=SYN),packet(collision,wrong_port,domain()),
                                     packet(wrong_port,collision,address())]),b'')


class AddressMatching(unittest.TestCase):
    def test_only_unique_socket_of_same_process_and_exact_port(self):
        table = (b'USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n'
                 b'root 3proxy 201 8 tcp4 10.137.1.2:57772 192.0.2.10:8088\n'
                 b'root 3proxy 202 7 tcp4 10.137.1.2:57772 192.0.2.11:8088\n'
                 b'root 3proxy 201 9 tcp4 10.137.1.2:57773 192.0.2.12:8088\n'
                 b'root other 201 1 tcp4 10.137.1.2:57772 192.0.2.13:8088\n')
        bind = '10.137.1.2:57772'
        with patch.object(subprocess,'check_output',return_value=table) as query:
            self.assertEqual(observer.peer('201',bind,8088),'192.0.2.10')
            self.assertIsNone(observer.peer('201',bind,443))
            self.assertIsNone(observer.peer('203',bind,8088))
            self.assertIsNone(observer.peer('201','10.137.1.3:57772',8088))
            query.return_value += b'root 3proxy 201 10 tcp4 10.137.1.2:57772 192.0.2.14:8088\n'
            self.assertIsNone(observer.peer('201',bind,8088))


class Sessions(unittest.TestCase):
    def setUp(self):
        self.sessions = observer.Sessions(CLIENT[0],OWNERS)
        self.peer = self.enterContext(patch.object(observer,'peer',return_value='203.0.113.8'))

    def send(self,*args,ts=1000,**kwargs):
        return self.sessions.process(ts,packet(*args,**kwargs))

    def test_independent_flows_mismatched_ack_failure_and_reset(self):
        for src,dst in ((CLIENT,PROXY),(OTHER,PROXY),(CLIENT,SECOND)):
            self.send(src,dst,flags=SYN)
            self.assertIsNone(self.send(src,dst,AUTH))
            event = self.send(src,dst,domain(),options=True)
            self.assertEqual((event['client_port'],event['proxy_port']),(src[1],dst[1]))
            self.assertEqual((event['event'],event['domain'],event['ip']),('CONNECT','service.test',None))
            self.assertIsNone(self.send(src,dst,domain()))
        ack = 100+len(domain())
        self.assertIsNone(self.send(PROXY,CLIENT,address(),ack=ack+1))
        denied = self.send(PROXY,OTHER,address(code=2),ack=ack,ts=6000)
        self.assertEqual((denied['event'],denied['code'],denied['ms']),('ERROR',2,5))
        self.assertIsNone(denied['ip'])
        self.peer.assert_not_called()
        self.assertEqual(self.send(OTHER,PROXY,flags=RST)['event'],'RESET')
        self.assertIsNone(self.send(OTHER,PROXY,flags=FIN))
        ok = self.send(SECOND,CLIENT,address(),ack=ack)
        self.peer.assert_called_once_with(OWNERS[SECOND],'198.51.100.7:40000',443)
        self.assertEqual((ok['event'],ok['code'],ok['ip'],ok['bind']),('OK',0,'203.0.113.8','198.51.100.7'))
        self.assertIsNone(self.send(SECOND,CLIENT,address(),ack=ack))
        self.peer.return_value = None
        self.assertIsNone(self.send(PROXY,CLIENT,address(),ack=ack)['ip'])

    def test_literal_and_first_fin_with_sequence_wrap(self):
        req = address('2001:db8::3',8080,1)
        self.send(flags=SYN)
        row = self.send(data=req,seq=2**32-20)
        self.assertEqual((row['domain'],row['ip'],row['port']),(None,'2001:db8::3',8080))
        self.assertEqual(self.send(PROXY,CLIENT,address(),seq=2**32-9,ack=2)['event'],'OK')
        self.peer.assert_not_called()
        fin = self.send(PROXY,CLIENT,flags=FIN,seq=91,ack=42,ts=12000)
        self.assertEqual((fin['event'],fin['tx_mod32'],fin['rx_mod32'],fin['ms']),('FIN',40,90,11))
        self.assertIsNone(self.send(flags=FIN))

    def test_no_transfer_counts_on_refusal_or_missing_reply(self):
        for reply in (False,True):
            self.send(flags=SYN)
            self.send(data=domain())
            if reply:
                self.send(PROXY,CLIENT,address(code=5),ack=100+len(domain()))
            row = self.send(flags=FIN)
            self.assertEqual(row.get('code'),5 if reply else None)
            self.assertFalse({'tx_mod32','rx_mod32'} & row.keys())

    def test_no_attach_midstream_or_untrusted_names(self):
        self.assertIsNone(self.send(data=domain()))
        self.assertIsNone(self.send(('192.0.2.77',50100),PROXY,flags=SYN))
        self.assertIsNone(self.send(CLIENT,(SECOND[0],PROXY[1]),flags=SYN))
        self.assertFalse(self.sessions.flows)
        self.send(flags=SYN)
        for name in (b'',b'private\nforged',b'user:pass@host',b'\x1b[2Jhost',b'host\0',
                     b'a\xff',b'--help',b'host/path',b'host%20',b'x'*255):
            with self.subTest(name=name):
                self.assertIsNone(self.send(data=domain(name)))
        self.assertIsNone(self.send(flags=RST))
        self.assertFalse(self.sessions.flows)
        self.peer.assert_not_called()
