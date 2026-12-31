"""Synthetic OpenBSD process, socket and packet data. No live capture or SSH."""
from contextlib import redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
import shlex
import shutil
import struct
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import socks_observer as observer
import socks_log as log


LAN = ('10.137.0.49', 54321)
CLIENT = '10.137.0.2'
NETSTAT = b"""Active Internet connections (only servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp        0      0  10.137.0.49.54321     *.*                    LISTEN
tcp        0      0  10.137.0.49.22        *.*                    LISTEN
"""
FSTAT = b"""USER     CMD          PID   FD DEV      INUM       MODE    R/W     SZ|DV
root     3proxy     23042    7* internet stream tcp 0x1234 10.137.0.49:54321
root     3proxy     23042    8* internet stream tcp 0x5678 10.137.0.49:54321 <-- 10.137.0.2:50607
root     3proxy     23042    9* internet stream tcp 0xabc0 10.137.1.2:33001 --> 192.0.2.1:443
root     3proxy     23042   10* internet stream tcp 0xabc1 10.137.1.2:33002 --> 192.0.2.2:443
root     3proxy     23043    8* internet stream tcp 0xabc2 10.137.1.2:33001 --> 192.0.2.3:443
root     sshd       23044    3* internet stream tcp 0xabc3 10.137.0.49:22
root     3proxy     23042   11* internet dgram udp 10.137.1.2:34123 <-> 192.0.2.4:53
"""


class OpenBSDSockets(unittest.TestCase):
    def setUp(self):
        self.netstat, self.fstat = NETSTAT, FSTAT
        self.enterContext(patch.object(observer,'SYSTEM','openbsd'))
        self.enterContext(patch.object(observer.subprocess,'check_output',side_effect=self.snapshot))

    def snapshot(self, args, **kwargs):
        self.assertEqual(kwargs['env'], {'LC_ALL':'C'})
        self.assertGreater(kwargs['timeout'], 0)
        if args == ('/usr/bin/fstat','-n'):
            return self.fstat
        self.assertEqual(args,('/usr/bin/netstat','-ln','-p','tcp'))
        return self.netstat

    def test_listener_must_be_owned_by_one_proxy_and_listening(self):
        self.assertEqual(observer.owners_for([LAN]),{LAN:'23042'})
        with self.assertRaisesRegex(ValueError,'listener'):
            observer.owners_for([LAN,(LAN[0],22)])
        self.netstat = NETSTAT.replace(b'LISTEN',b'CLOSED')
        with self.assertRaisesRegex(ValueError,'listener'):
            observer.owners_for([LAN])
        self.netstat = NETSTAT
        self.fstat += b'root 3proxy 23045 3* internet stream tcp 0x111 10.137.0.49:54321\n'
        with self.assertRaisesRegex(ValueError,'listener'):
            observer.owners_for([LAN])

    def test_only_unique_outgoing_peer_of_selected_pid(self):
        bind = '10.137.1.2:33001'
        self.assertEqual(observer.peer('23042',bind,443),'192.0.2.1')
        self.assertEqual(observer.peer('23043',bind,443),'192.0.2.3')
        self.assertIsNone(observer.peer('23042',bind,80))
        self.assertIsNone(observer.peer('23042','10.137.0.49:54321',50607))
        self.assertIsNone(observer.peer('23042','10.137.1.2:34123',53))
        self.fstat += b'root 3proxy 23042 14* internet stream tcp 0x999 10.137.1.2:33001 --> 192.0.2.4:443\n'
        self.assertIsNone(observer.peer('23042',bind,443))

    def test_freebsd_filter(self):
        args = observer.capture_args(CLIENT,[LAN])
        self.assertEqual(args[-1],observer.expression(CLIENT,[LAN]))
        self.assertEqual(args[1:-1],['-p','-nn','-i','vtnet0','--immediate-mode','-U','-s','384','-w','-'])

    @unittest.skipUnless(shutil.which('tcpdump'),'offline compiler required')
    def test_openbsd_filter_compiled_from_same_expression(self):
        with patch.object(observer,'expression',wraps=observer.expression) as expression:
            program = log.compiled_filter([LAN])
            expression.assert_called_once_with(CLIENT,[LAN])
        record = struct.pack('<H',len(program))+program
        self.assertEqual(observer.read_program(BytesIO(record)),program)
        for bad in (b'',record[:-1],b'\x00\x00',b'\x09\x00'+bytes(9),struct.pack('<H',4097)):
            with self.assertRaisesRegex(ValueError,'filter'):
                observer.read_program(BytesIO(bad))

    def test_openbsd_never_reads_or_reports_ready_before_filter(self):
        lib = MagicMock()
        lib.pcap_datalink.return_value = 1
        lib.pcap_setfilter.return_value = -1
        lib.pcap_setnonblock.return_value = 0
        with (patch('glob.glob',return_value=['/usr/lib/libpcap.so.10.0']),
              patch('ctypes.CDLL',return_value=lib),
              patch.object(observer.select,'select',return_value=([0],[],[])),
              patch.object(observer,'emit') as emit):
            sessions = observer.Sessions(CLIENT,{LAN:'23042'})
            with self.assertRaisesRegex(ValueError,'bpf'):
                observer.watch_openbsd(sessions,bytes(8))
            lib.pcap_next_ex.assert_not_called()
            lib.pcap_close.assert_called_once()
            emit.assert_not_called()
            lib.pcap_setfilter.return_value = 0
            observer.watch_openbsd(sessions,bytes(8))
            self.assertEqual(lib.pcap_open_live.call_args.args[:4],(b'vio0',384,0,50))
            emit.assert_called_once_with({'event':'READY'})
            self.assertEqual(lib.pcap_close.call_count,2)

    def test_mismatch_refused_before_any_capture(self):
        with patch.object(observer.subprocess,'Popen') as capture:
            with self.assertRaisesRegex(ValueError,'platform'):
                observer.watch('freebsd',CLIENT,[LAN])
            capture.assert_not_called()
            observer.subprocess.check_output.assert_not_called()

    def test_pcap_stream_ready_only_after_listener_and_valid_header(self):
        header = struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,384,1)
        with (patch.object(observer,'SYSTEM','freebsd'),
              patch.object(observer,'owners_for',return_value={LAN:'23042'}),
              patch.object(observer.subprocess,'Popen') as popen,
              patch.object(observer.signal,'signal'),
              patch.object(observer.select,'select') as select,
              patch.object(observer.os,'read',side_effect=[header[:8],header[8:]]),
              patch.object(observer,'emit') as emit):
            process = popen.return_value.__enter__.return_value
            select.side_effect = [([process.stdout],[],[]),([process.stdout],[],[]),([0],[],[])]
            observer.watch('freebsd',CLIENT,[LAN])
            emit.assert_called_once_with({'event':'READY'})
            self.assertEqual(popen.call_args.args[0],observer.capture_args(CLIENT,[LAN]))
            process.terminate.assert_called_once()
            process.wait.assert_called_once_with(timeout=2)


class Viewer(unittest.TestCase):
    def setUp(self):
        self.current = self.enterContext(patch.object(log.firewall_os,'current'))
        self.enterContext(redirect_stderr(StringIO()))
        self.enterContext(patch.object(log.endpoint,'deployed',return_value=log.endpoint.Endpoint(*LAN)))
        self.enterContext(patch.object(log,'viewer_lock'))
        self.enterContext(patch.object(log.transition,'check_proxy_route'))
        self.enterContext(patch.object(log.access,'pinned',return_value=('uuid','pin','pinned')))
        self.enterContext(patch.object(log.access,'identity',return_value='uuid'))
        self.enterContext(patch.object(log.access,'configure'))
        self.enterContext(patch.object(log.admin_key,'prepare'))
        self.enterContext(patch.object(log.admin_key,'usable'))
        self.compile = self.enterContext(patch.object(log,'compiled_filter',return_value=bytes(8)))
        self.enterContext(patch.object(log,'follow'))
        self.history = self.enterContext(patch.object(log.socks_history,'display'))
        self.ssh = self.enterContext(patch.object(log.subprocess,'Popen'))

    def test_only_history_does_not_start_capture_and_live_does_not_read_history(self):
        self.current.return_value = 'openbsd'
        args = ['--node','primary','--socks']
        log.start(log.options(args+['--history','10']))
        self.history.assert_called_once()
        self.ssh.assert_not_called()
        self.compile.assert_not_called()
        log.start(log.options(args+['--live']))
        self.history.assert_called_once()
        self.ssh.assert_called_once()

    def test_selected_system_sent_to_pinned_observer(self):
        for system in ('openbsd','freebsd'):
            with self.subTest(system=system):
                self.current.return_value = system
                log.start(log.options(['--node','sys-firewall','--service','socks']))
                args = self.ssh.call_args.args[0]
                self.assertEqual(args[-2],LAN[0])
                self.assertEqual(shlex.split(args[-1])[-3:],[system,CLIENT,f'{LAN[0]}:{LAN[1]}'])

    def test_changed_profile_stops_before_ssh(self):
        self.current.side_effect = ['openbsd','freebsd']
        with self.assertRaisesRegex(ValueError,'ОС'):
            log.start(log.options(['--node','sys-firewall','--service','socks']))
        self.ssh.assert_not_called()

    def parallel_fixture(self):
        self.current.return_value = 'freebsd'
        self.ep = log.endpoint.Endpoint('10.137.0.50',54322)
        self.binding = dict(receipt='digest',primary_uuid='primary',net_uuid='net')
        self.enterContext(patch.object(log.profiles.OPENBSD,'check_manifest'))
        self.load = self.enterContext(patch.object(log.profiles.OPENBSD,'load',return_value={'uuid':'second'}))
        self.enterContext(patch.object(log.profiles.OPENBSD,'pair',return_value=self.ep))
        self.enterContext(patch.object(log.profiles.OPENBSD,'binding',return_value=self.binding))
        self.receipt = self.enterContext(patch.object(log.profiles.OPENBSD,'receipt',
                                        return_value=({'host_key':'public'},'digest')))
        self.config = self.enterContext(patch.object(log.firewall_os,'_read',return_value=(self.binding,None)))
        log.access.identity.side_effect = {'sys-firewall':'primary','sys-net':'net','sys-openbsd':'second'}.__getitem__
        log.access.pinned.return_value = ('second','pin',self.ep.ip+' public')
        return log.options(['--system','openbsd','--service','socks'])

    def test_parallel_node_and_os_choose_same_pinned_source(self):
        opt = self.parallel_fixture()
        node = log.options(['--node','sys-openbsd','--socks'])
        self.assertEqual(log.resolve(opt),log.resolve(node))
        self.assertEqual(log.resolve(opt).label,'[sys-openbsd/OpenBSD/socks]')
        log.start(opt)
        self.history.assert_called_once()
        log.access.pinned.assert_called_once_with('sys-openbsd',self.ep.ip)
        self.compile.assert_called_once_with([self.ep])
        self.assertEqual(self.ssh.call_args.args[0][-2],self.ep.ip)
        data = self.ssh.return_value.__enter__.return_value.stdin.write.call_args.args[0]
        self.assertEqual(data,log.OBSERVER.read_bytes()+struct.pack('<H',8)+bytes(8))

    def test_parallel_missing_or_mismatched_deployment_never_falls_back(self):
        opt = self.parallel_fixture()
        self.load.side_effect = FileNotFoundError()
        with self.assertRaisesRegex(ValueError,'sys-openbsd'):
            log.start(opt)
        self.load.side_effect = None
        self.config.return_value = ({},None)
        with self.assertRaisesRegex(ValueError,'Регистрация'):
            log.start(opt)
        self.config.return_value = (self.binding,None)
        self.receipt.return_value = ({'host_key':'public'},'other')
        with self.assertRaisesRegex(ValueError,'Регистрация'):
            log.start(opt)
        self.receipt.return_value = ({'host_key':'public'},'digest')
        for uid,key in (('other','public'),('second','wrong')):
            log.access.pinned.return_value = (uid,'pin',self.ep.ip+' '+key)
            with self.assertRaisesRegex(ValueError,'UUID'):
                log.start(opt)
        self.binding['net_uuid'] = 'other'
        with self.assertRaisesRegex(ValueError,'Регистрация'):
            log.start(opt)
        self.ssh.assert_not_called()

    def test_primary_openbsd_and_forbidden_cross_node_listen(self):
        self.current.return_value = 'openbsd'
        opt = log.options(['--system','OpenBSD','--service','socks'])
        self.assertEqual(log.resolve(opt).node,'sys-firewall')
        with self.assertRaisesRegex(ValueError,'не настроен'):
            log.resolve(log.options(['--system','freebsd','--service','socks']))
        opt.listen = [log.endpoint.Endpoint('10.137.0.50',54322)]
        with self.assertRaisesRegex(ValueError,'--listen'):
            log.start(opt)
        log.access.pinned.assert_not_called()
        self.ssh.assert_not_called()
