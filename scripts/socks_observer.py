"""Ephemeral BSD observer. Only validated SOCKS metadata crosses SSH."""
from collections import OrderedDict
from ipaddress import ip_address
import json
import os
import re
import select
import signal
import struct
import subprocess
import sys
import time

SYSTEM = os.uname().sysname.lower()

# Only complete, standalone SOCKS5 CONNECT messages and data-free TCP lifecycle
# packets. In particular, never request password negotiation or stream contents.
OFFSET = '((tcp[12] & 0xf0) >> 2)'
SIZE = f'(ip[2:2] - ((ip[0] & 15) << 2) - {OFFSET})'


def expression(client, listeners):
    def servers(direction):
        return ' or '.join(f'({direction} host {ip} and {direction} port {port})' for ip,port in listeners)
    outbound = f'(src host {client} and ({servers("dst")}))'
    inbound = f'(dst host {client} and ({servers("src")}))'
    start = f'tcp[{OFFSET}:4]'
    domain = f'({start} = 0x05010003 and {SIZE} = tcp[{OFFSET}+4] + 7)'
    # Share the address checks between CONNECT and its reply.
    direction = (f'((src host {client} and tcp[{OFFSET}:2] = 0x0501) or '
                 f'(dst host {client} and tcp[{OFFSET}] = 5 and tcp[{OFFSET}+1] <= 8))')
    numeric = (f'((tcp[{OFFSET}+2:2] = 1 and {SIZE} = 10) or '
               f'(tcp[{OFFSET}+2:2] = 4 and {SIZE} = 22))')
    return (f'ip and tcp and (ip[6:2] & 0x3fff = 0) and ({outbound} or {inbound}) and '
            f'(({SIZE} = 0 and tcp[13] & 7 != 0) or (src host {client} and {domain}) '
            f'or ({direction} and {numeric}))')


def table(*args):
    out = subprocess.check_output(args, timeout=3, stderr=subprocess.DEVNULL, env={'LC_ALL':'C'})
    return out.decode('ascii','replace').splitlines()


def openbsd_sockets(flag):
    # fstat identifies the process and shows outgoing peers with "-->".
    # An unconnected descriptor alone does not establish that it is listening.
    listening = set()
    if flag == '-l':
        for line in table('/usr/bin/netstat','-ln','-p','tcp'):
            fields = line.split()
            if len(fields) == 6 and fields[0] == 'tcp' and fields[4:] == ['*.*','LISTEN']:
                ip, _, port = fields[3].rpartition('.')
                listening.add(f'{ip}:{port}')
    for line in table('/usr/bin/fstat','-n'):
        fields = line.split()
        if (len(fields) not in (9,11) or fields[1] != '3proxy' or not fields[2].isdecimal()
                or not re.fullmatch(r'[0-9]+\*',fields[3])
                or fields[4:7] != ['internet','stream','tcp']):
            continue
        pid, local = fields[2], fields[8]
        if len(fields) == 9 and local in listening:
            yield pid, local, '*:*'
        elif flag == '-c' and len(fields) == 11 and fields[9] == '-->':
            yield pid, local, fields[10]


def sockets(flag):
    if SYSTEM == 'openbsd':
        yield from openbsd_sockets(flag)
        return
    for line in table('/usr/bin/sockstat','-4',flag,'-P','tcp'):
        fields = line.split()
        if len(fields) >= 7 and fields[1] == '3proxy' and fields[4] == 'tcp4':
            yield fields[2], fields[5], fields[6]


def peer(pid, bind, port):
    # RFC 1928 BND.ADDR is the proxy's own socket, NOT the destination.
    matches = [remote for owner, local, remote in sockets('-c') if owner == pid and local == bind]
    if len(matches) == 1:
        address, _, dest = matches[0].rpartition(':')
        if dest == str(port):
            return str(ip_address(address))
    return None


def target(data):
    if data[:3] != b'\x05\x01\0' or len(data) < 8:
        return None
    if data[3] == 3 and data[4]+7 == len(data):
        name = data[5:-2]
        if len(name) > 254 or not re.fullmatch(rb'[A-Za-z0-9_][A-Za-z0-9_.-]*', name):
            return None
        return name.decode('ascii').lower(), None
    if (data[3],len(data)) in ((1,10),(4,22)):
        return None, str(ip_address(data[4:-2]))
    return None


def frame(packet):
    if len(packet) < 54 or packet[12:14] != b'\x08\x00' or packet[14] >> 4 != 4 or packet[23] != 6:
        return
    ip = packet[14:14+int.from_bytes(packet[16:18],'big')]
    tcp = ip[(ip[0] & 15)*4:] if len(ip) >= 20 else b''
    if len(tcp) < 20 or not 20 <= (offset := (tcp[12] >> 4)*4) <= len(tcp):
        return
    src, dst, seq, ack = struct.unpack_from('!HHII', tcp)
    return ((str(ip_address(ip[12:16])),src), (str(ip_address(ip[16:20])),dst),
            seq, ack, tcp[13], tcp[offset:])


class Sessions:
    def __init__(self, client, owners):
        self.client, self.owners = client, owners
        self.flows = OrderedDict()

    def process(self, ts, packet):
        parsed = frame(packet)
        if not parsed:
            return
        src, dst, seq, ack, flags, data = parsed
        outgoing = src[0] == self.client
        client, proxy = (src,dst) if outgoing else (dst,src)
        if client[0] != self.client or proxy not in self.owners:
            return
        key = client, proxy
        if outgoing and flags & 2 and not flags & 16 and not data:
            # Require a fresh SYN. A stream already open at attach time might
            # contain bytes which resemble a second SOCKS request.
            self.flows[key] = {}
            self.flows.move_to_end(key)
            if len(self.flows) > 4096:
                self.flows.popitem(last=False)
            return
        state = self.flows.get(key)
        if state is None:
            return
        if flags & 5 and not data:
            self.flows.pop(key)
            if not state:
                return
            row = state['row']
            event = 'RESET' if flags & 4 else 'FIN'
            counts = {}
            if event == 'FIN' and row.get('code') == 0 and flags & 16:
                tx, rx = (seq,ack) if outgoing else (ack,seq)
                # Lower 32 bits of the two TCP sequence deltas at first FIN.
                counts = dict(tx_mod32=(tx-state['request']) % 2**32,
                              rx_mod32=(rx-state['reply']) % 2**32)
            return dict(row, event=event, ts=ts, ms=max(0,(ts-state['ts'])//1000), **counts)
        if outgoing and not state and data:
            parsed = target(data)
            if not parsed:
                return
            host, literal = parsed
            row = dict(event='CONNECT', ts=ts, client=client[0], client_port=client[1],
                       proxy=proxy[0], proxy_port=proxy[1], domain=host, ip=literal,
                       port=int.from_bytes(data[-2:],'big'))
            state.update(row=row, ts=ts, request=(seq+len(data)) % 2**32)
            return row.copy()
        if outgoing or not state or 'reply' in state or ack != state['request']:
            return
        if (len(data) not in (10,22) or data[0] != 5 or data[1] > 8 or data[2] != 0
                or (data[3],len(data)) not in ((1,10),(4,22))):
            return
        row = state['row']
        state['reply'] = (seq+len(data)) % 2**32
        row.update(event='ERROR' if data[1] else 'OK', ts=ts, code=data[1],
                   ms=max(0,(ts-state['ts'])//1000))
        if not data[1]:
            addr, port = str(ip_address(data[4:-2])), int.from_bytes(data[-2:],'big')
            row.update(bind=addr, bind_port=port)
            if row['domain'] is not None and port:
                row['ip'] = peer(self.owners[proxy], f'{addr}:{port}', row['port'])
        return row.copy()


def emit(row):
    print(json.dumps(row, separators=(',',':')),flush=True)


def stop(signum, frame):
    raise SystemExit(128+signum)


def capture_args(client, listeners):
    return ['/usr/sbin/tcpdump','-p','-nn','-i','vtnet0','--immediate-mode','-U',
            '-s','384','-w','-',expression(client, listeners)]


def read_program(stream):
    length = int.from_bytes(stream.read(2),'little')
    if not 8<=length<=512*8 or length%8 or sys.byteorder!='little':
        raise ValueError('filter')
    program = stream.read(length)
    if len(program)!=length:
        raise ValueError('filter')
    return program


def watch_openbsd(sessions, program):
    """OpenBSD's native filter compiler runs out of registers on this expression.
    Install the offline-compiled Ethernet filter before reading any packets.
    """
    import ctypes as c
    import glob

    class Program(c.Structure):
        _fields_ = [('count',c.c_uint),('instructions',c.c_void_p)]

    class Header(c.Structure):
        # OpenBSD pcap.h uses struct bpf_timeval, *not* libc's timeval.
        _fields_ = [(name,c.c_uint32) for name in ('sec','usec','size','length')]

    libraries = glob.glob('/usr/lib/libpcap.so.*')
    if len(libraries)!=1:
        raise ValueError('libpcap')
    try:
        lib = c.CDLL(libraries[0])

        def bind(name, result, *args):
            function = getattr(lib,'pcap_'+name)
            function.restype, function.argtypes = result, args
            return function

        ptr, integer, string = c.c_void_p, c.c_int, c.c_char_p
        open_live = bind('open_live',ptr,string,integer,integer,integer,string)
        close = bind('close',None,ptr)
        datalink = bind('datalink',integer,ptr)
        setfilter = bind('setfilter',integer,ptr,c.POINTER(Program))
        nonblock = bind('setnonblock',integer,ptr,integer,string)
        next_ex = bind('next_ex',integer,ptr,c.POINTER(c.POINTER(Header)),c.POINTER(ptr))
    except (AttributeError,OSError):
        raise ValueError('libpcap') from None
    error = c.create_string_buffer(256)
    handle = open_live(b'vio0',384,0,50,error)
    if not handle:
        raise ValueError(capture_failure(error.value))
    try:
        if datalink(handle)!=1:
            raise ValueError('format')
        instructions = c.create_string_buffer(program)
        bpf = Program(len(program)//8,c.addressof(instructions))
        if setfilter(handle,c.byref(bpf)) or nonblock(handle,1,error):
            raise ValueError('bpf')
        header, data = c.POINTER(Header)(), ptr()
        emit({'event':'READY'})
        check = time.monotonic()+10
        # Poll nonblocking reads even on kernels which only mark a full
        # BPF buffer readable. Bound each batch so SSH EOF always stops us.
        while not select.select([0],[],[],0.05)[0]:
            if time.monotonic()>=check:
                if owners_for(sessions.owners)!=sessions.owners:
                    raise ValueError('listener')
                check = time.monotonic()+10
            for _ in range(256):
                result = next_ex(handle,c.byref(header),c.byref(data))
                if result==0:
                    break
                if result!=1 or not header or not data:
                    raise ValueError('capture')
                h = header.contents
                if h.size>384 or h.size>h.length or h.usec>=1000000:
                    raise ValueError('format')
                event = sessions.process(h.sec*1000000+h.usec,c.string_at(data,h.size))
                if event:
                    emit(event)
    finally:
        close(handle)


def owners_for(listeners):
    active = {(local,pid) for pid,local,_ in sockets('-l')}
    owners = {}
    for ip,port in listeners:
        ids = [pid for local,pid in active if local == f'{ip}:{port}']
        if len(ids) != 1:
            raise ValueError('listener')
        owners[ip,port] = ids[0]
    return owners


def capture_failure(data):
    """Keep arbitrary tcpdump stderr, filenames and packet details off the SSH stream."""
    data = data.lower()
    for reason, words in (
            ('registers', (b'too many registers',)),
            ('filter', (b'syntax error',b'filter expression',b'parse error',b'filter program',b'bad filter',b'pcap_compile')),
            ('arguments', (b'usage:',b'invalid option',b'unknown option',b'illegal option')),
            ('permission', (b'permission denied',b'operation not permitted')),
            ('interface', (b'no such device',b'not configured',b'interface is not up')),
            ('bpf', (b'bpf',b'biocsetf')),
            ('invalid', (b'invalid argument',)),
            ('unavailable', (b'no such file',b'not found'))):
        if any(word in data for word in words):
            return reason
    return 'capture'


def watch(expected, client, listeners):
    if SYSTEM not in ('freebsd','openbsd') or expected != SYSTEM:
        raise ValueError('platform')
    owners = owners_for(listeners)
    sessions = Sessions(client, owners)
    if SYSTEM == 'openbsd':
        return watch_openbsd(sessions,read_program(sys.stdin.buffer))
    args = capture_args(client, listeners)
    with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,bufsize=0) as proc:
        try:
            signal.signal(signal.SIGHUP, stop)
            signal.signal(signal.SIGTERM, stop)
            # The SSH client holds stdin open only while the viewer is alive.
            buf = bytearray()
            diagnostic = b''
            inputs = [0,proc.stdout,proc.stderr]
            header = True
            check = time.monotonic()+10
            while True:
                ready = select.select(inputs,[],[],1)[0]
                if 0 in ready:
                    return
                if proc.stderr in ready:
                    fragment = os.read(proc.stderr.fileno(),4096)
                    if not fragment:
                        inputs.remove(proc.stderr)
                    diagnostic = (diagnostic+fragment)[-4096:]
                if time.monotonic() >= check:
                    if owners_for(listeners) != owners:
                        raise ValueError('listener')
                    check = time.monotonic()+10
                if proc.stdout not in ready:
                    continue
                chunk = os.read(proc.stdout.fileno(),65536)
                if not chunk:
                    raise ValueError(capture_failure(diagnostic))
                buf.extend(chunk)
                if header:
                    if len(buf)<24:
                        continue
                    if buf[:4] != b'\xd4\xc3\xb2\xa1' or struct.unpack_from('<I',buf,20)[0] != 1:
                        raise ValueError('format')
                    del buf[:24]
                    header = False
                    emit({'event':'READY'})
                while len(buf)>=16:
                    sec,usec,size,_ = struct.unpack_from('<IIII',buf)
                    if size>384:
                        raise ValueError('format')
                    if len(buf)<16+size:
                        break
                    event = sessions.process(sec*1000000+usec,bytes(buf[16:16+size]))
                    del buf[:16+size]
                    if event:
                        emit(event)
        finally:
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == '__main__':
    try:
        watch(sys.argv[1],sys.argv[2],[(ip,int(port)) for ip,port in (s.split(':') for s in sys.argv[3:])])
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        reason = str(error) if str(error) in ('capture','format','listener','platform','filter',
                'arguments','permission','interface','bpf','invalid','unavailable','registers','libpcap') else 'observer'
        if isinstance(error,FileNotFoundError):
            reason = 'unavailable'
        emit({'event':'FAIL','reason':reason})
        sys.exit(1)
