"""Use local pipes only. Never contact the deployment from unit tests."""
from contextlib import redirect_stderr, redirect_stdout
import fcntl
from io import StringIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import socks_log as log

SELECT = ['--node','sys-firewall','--service','socks']
ORIGIN = dict(node='sys-firewall',os='freebsd',service='socks')
EP = log.endpoint.Endpoint('10.137.0.49', 54321)
CONNECT = dict(event='CONNECT',ts=1000000,client='10.137.0.2',client_port=49998,
               proxy=EP.ip,proxy_port=EP.port,domain='lab.test',ip=None,port=443)
OK = dict(CONNECT,event='OK',ip='192.0.2.7',bind='10.137.1.2',bind_port=30123,code=0,ms=9)
FIN = dict(OK,event='FIN',ms=530,tx_mod32=9,rx_mod32=10)
ANSI = re.compile(r'\x1b\[([0-9;]*)m')


class Viewer(unittest.TestCase):
    def test_node_roles_resolve_to_registered_ids(self):
        for role,uid in dict(log.profiles.ALIASES,primary=log.PRIMARY).items():
            opts = log.options(['--node',role,'--service','socks'])
            self.assertEqual(opts.node,uid)

    def test_only_viewer_can_supply_source_label(self):
        for field in ('node','os','service'):
            self.assertFalse(log.valid(dict(CONNECT,**{field:'forged'}),[EP]))
        self.assertIn('[sys-firewall/FreeBSD/socks]',log.render(dict(CONNECT,**ORIGIN)))

    def test_explicit_node_and_service_required(self):
        with redirect_stderr(StringIO()):
            for args in ([],SELECT[:2],SELECT[2:],SELECT+SELECT[:2],SELECT+SELECT[2:],
                         SELECT+['--system','openbsd'],['--node','sys-net','--service','socks'],
                         SELECT[:2]+['--service','wifi']):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    log.options(args)

    def test_validated_fields_and_rendering(self):
        timeout = dict(CONNECT,event='RESET',ms=5000)
        refused = dict(CONNECT,event='ERROR',code=5,ms=2)
        for row in (CONNECT,OK,FIN,timeout,refused):
            self.assertTrue(log.valid(row,[EP]))
        self.assertIn('lab.test:443 → 192.0.2.7:443',log.render(OK))
        self.assertIn('выход=10.137.1.2:30123',log.render(OK))
        self.assertIn('REP=05 соединение отклонено',log.render(refused))
        self.assertIn('ответ SOCKS не зафиксирован',log.render(timeout))
        self.assertIn('↑9 ↓10',log.render(FIN))
        self.assertIn('[2001:db8::1]:443',log.render(dict(CONNECT,domain=None,ip='2001:db8::1')))
        for changes in (dict(domain='x\nforged'),dict(ip='\033[31m'),dict(ip='999.1.1.1'),
                        dict(ts=-1),dict(bind=None),dict(port=True),dict(code=1),dict(code=9),
                        dict(client_port=0),dict(app='curl'),dict(proxy_port=2000),
                        dict(client='10.137.0.3'),dict(event='ERROR'),dict(event='CONNECT'),
                        dict(domain=None,ip=None),dict(tx_mod32=0),dict(secret='private')):
            with self.subTest(changes=changes):
                self.assertFalse(log.valid(dict(OK,**changes),[EP]))
        for field in ('ts','code','bind','bind_port','domain','ms'):
            self.assertFalse(log.valid({k:v for k,v in OK.items() if k!=field},[EP]))

    def test_colors_preserve_text_and_highlight_fields(self):
        def style(line, field):
            self.assertIn(field,line)
            codes = ANSI.findall(line.partition(field)[0])
            self.assertTrue(codes and codes[-1] not in ('','0'),field)
            return codes[-1]

        styles = {}
        for row in (CONNECT,OK,FIN,dict(CONNECT,event='ERROR',code=5,ms=2),dict(CONNECT,event='RESET',ms=1)):
            row = dict(row,app='curl',pid=123)
            plain = log.render(row)
            colored = log.render(row,color=True)
            self.assertNotIn('\x1b',plain)
            self.assertEqual(ANSI.sub('',colored),plain)
            styles[row['event']] = style(colored,row['event'])
            for field in ('curl',row['domain'],row['ip']):
                if field:
                    style(colored,field)
        self.assertEqual(len({styles[name] for name in ('CONNECT','OK','ERROR')}),3)

    def test_blocked_connect_is_red_only_on_policy_denial(self):
        denied = dict(CONNECT,event='ERROR',code=2,ms=12,app='curl',pid=1024)
        plain = log.render(denied)
        self.assertIn('BLOCKED curl[1024]',plain)
        self.assertIn('lab.test:443',plain)
        self.assertIn('REP=02 отказ по правилам доступа или авторизации',plain)
        self.assertEqual(log.render(denied,color=True),'\x1b[1;31m'+plain+'\x1b[0m')
        for row in (dict(denied,code=5),dict(denied,event='FIN'),dict(CONNECT,event='RESET',ms=12)):
            self.assertNotIn('BLOCKED',log.render(row))
        data = b''.join(json.dumps(item).encode()+b'\n' for item in
                        ({'event':'READY'},dict(CONNECT,event='ERROR',code=2,ms=12)))
        with self.assertRaisesRegex(ValueError,'Поток остановлен'):
            self.follow(data,'--no-process','--json','--color','always')
        row = json.loads(self.output.getvalue())
        self.assertEqual((row['event'],row['code']),('ERROR',2))

    def test_auto_color_respects_terminal_and_environment(self):
        self.assertEqual(log.options(SELECT).color,'auto')
        with patch.object(sys.stdout,'isatty',return_value=True),patch.dict(os.environ,TERM='xterm',NO_COLOR=''):
            self.assertTrue(log.use_color('auto'))
            with patch.dict(os.environ,TERM='dumb'):
                self.assertFalse(log.use_color('auto'))
            with patch.dict(os.environ,NO_COLOR='1'):
                self.assertFalse(log.use_color('auto'))

    def follow(self, data, *args):
        opt = log.options(SELECT+list(args))
        r,w = os.pipe()
        with os.fdopen(w,'wb') as stream:
            stream.write(data)
        self.output = StringIO()
        with os.fdopen(r,'rb') as stream,redirect_stdout(self.output),redirect_stderr(StringIO()):
            read = os.read
            with patch.object(log.os,'read',side_effect=lambda fd,n: read(fd,53)):
                log.follow(SimpleNamespace(stdout=stream),[EP],opt,log.Source(ep=EP,**ORIGIN))

    def test_stream_and_local_app_survive_fragmented_reads(self):
        data = b''.join(json.dumps(item).encode()+b'\n' for item in ({'event':'READY'},CONNECT,OK,FIN))
        with patch.object(log,'Processes') as proc:
            proc.return_value.lookup.return_value = ('curl',123)
            with self.assertRaisesRegex(ValueError,'Поток остановлен'):
                self.follow(data,'--json')
            proc.return_value.lookup.assert_called_once_with('10.137.0.2',49998,*EP)
            self.assertEqual([json.loads(s) for s in self.output.getvalue().splitlines()],
                             [dict(item,app='curl',pid=123,**ORIGIN) for item in (CONNECT,OK,FIN)])
            proc.reset_mock()
            with self.assertRaisesRegex(ValueError,'Поток остановлен'):
                self.follow(data,'--json','--no-process')
            self.assertNotIn('"app"',self.output.getvalue())
            proc.assert_not_called()

    def test_stream_color_modes_and_plain_json(self):
        data = b''.join(json.dumps(item).encode()+b'\n' for item in ({'event':'READY'},CONNECT,OK))
        for mode in ('auto','always','never'):
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'Поток остановлен'):
                self.follow(data,'--no-process','--color',mode)
            lines = self.output.getvalue().splitlines()
            self.assertEqual(lines,[log.render(dict(row,**ORIGIN),color=mode=='always') for row in (CONNECT,OK)])
            with self.subTest(mode=mode,json=True),self.assertRaisesRegex(ValueError,'Поток остановлен'):
                self.follow(data,'--no-process','--color',mode,'--json')
            self.assertNotIn('\x1b',self.output.getvalue())
            self.assertEqual([json.loads(s) for s in self.output.getvalue().splitlines()],[dict(CONNECT,**ORIGIN),dict(OK,**ORIGIN)])

    def test_reject_bad_stream_without_relaying_its_contents(self):
        for line in (b'{"event":"FAIL","reason":"listener"}',b'{"event":"READY","event":"READY"}',
                     b'{"event":"READY"}\n{"event":"READY"}',b'x'*1025,b'[1]',b'private'):
            with self.subTest(line=line[:16]),self.assertRaises(ValueError):
                self.follow(line+b'\n')
            self.assertEqual(self.output.getvalue(),'')

    def test_cli_and_endpoints(self):
        options = log.options(SELECT+['--listen','10.137.0.49:54321','--listen','10.137.0.49:54322'])
        self.assertEqual(options.listen,[EP,(EP.ip,54322)])
        with redirect_stderr(StringIO()):
            for args in (['--seconds','0'],['--listen','10.137.0.2:1234'],['--listen','10.137.1.2:2020'],
                         ['--listen','10.137.0.3:22'],['--listen','10.137.0.3:1234;id']):
                with self.assertRaises(SystemExit):
                    log.options(SELECT+args)
        for args in ([],['logs'],['socks','log'],['--debug','socks','log'],['logs','--socks'],['--debug','logs','--socks']):
            result = subprocess.run([ROOT/'netvm',*args,'--help'],capture_output=True,timeout=10,check=True)
            self.assertIn(b'--no-process',result.stdout)
            self.assertIn(b'--service',result.stdout)
            self.assertIn(b'--node',result.stdout)
            self.assertNotIn(b'[LOG]',result.stdout+result.stderr)

    def test_repair_legacy_lock_once_then_hold_shared_lock(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))/'lock'
        path.touch()
        inode = path.stat().st_ino
        self.enterContext(patch.object(log.development,'LOCK',path))
        markers = self.enterContext(patch.object(log.development,'check_markers'))
        helper = self.enterContext(patch.object(log.development,'privileged'))
        self.enterContext(patch.object(sys.stdin,'isatty',return_value=True))
        with path.open('rb') as other, redirect_stderr(StringIO()):
            with patch.object(Path,'open',side_effect=[PermissionError(),path.open('rb')]):
                with log.viewer_lock():
                    helper.assert_called_once_with('--prepare-lock',noninteractive=False)
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with log.viewer_lock():
                self.assertEqual(path.stat().st_ino,inode)
            self.assertEqual(markers.call_count,2)
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError,'переключение'):
                with log.viewer_lock():
                    self.fail('exclusive lock bypassed')
            self.assertEqual(helper.call_count,1)

    def test_no_sudo_without_need_and_no_bypass_when_denied(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))/'lock'
        self.enterContext(patch.object(log.development,'LOCK',path))
        self.enterContext(patch.object(sys.stdin,'isatty',return_value=False))
        self.enterContext(redirect_stderr(StringIO()))
        with patch.object(subprocess,'run',side_effect=subprocess.CalledProcessError(1,'sudo')) as run:
            with self.assertRaisesRegex(ValueError,'sudo'):
                with log.viewer_lock():
                    self.fail('no lock')
            self.assertEqual(run.call_args.args[0][:2],['sudo','-n'])
            self.assertEqual(run.call_args.args[0][-1],'--prepare-lock')
            path.touch()
            with patch.object(log.development,'check_markers',side_effect=PermissionError()):
                with self.assertRaisesRegex(ValueError,'sudo'):
                    with log.viewer_lock():
                        self.fail('unchecked transition state')
            self.assertEqual(run.call_args.args[0][-1],'--check-markers')
            with patch.object(log.development,'check_markers'),log.viewer_lock():
                self.assertEqual(run.call_count,2)

    def test_refuse_blind_host_or_missing_pin_before_ssh(self):
        with tempfile.TemporaryDirectory() as work:
            lock = Path(work)/'lock'
            lock.touch()
            self.enterContext(patch.object(log.development,'LOCK',lock))
            self.enterContext(patch.object(log.endpoint,'deployed',return_value=EP))
            self.enterContext(patch.object(log.transition,'check_proxy_route'))
            pinned = self.enterContext(patch.object(log.access,'pinned',return_value=('uuid',None,None)))
            spawn = self.enterContext(patch.object(subprocess,'Popen'))
            with patch.object(log.development,'check_markers',side_effect=ValueError('Blind Host')):
                with self.assertRaisesRegex(ValueError,'Blind Host'):
                    log.start(log.options(SELECT))
            pinned.assert_not_called()
            with patch.object(log.development,'check_markers'):
                with self.assertRaisesRegex(ValueError,'ключ SSH'):
                    log.start(log.options(SELECT))
            spawn.assert_not_called()
