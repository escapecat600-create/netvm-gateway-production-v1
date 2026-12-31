"""Feed only in-memory synthetic Ethernet records to the guest's Lua decoder."""
import ctypes as c
import ctypes.util
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import socks_log as log
import test_netbsd_offline as lab
from test_socks_observer import packet,domain,address,AUTH,SYN,FIN

LAN = log.endpoint.Endpoint('10.137.0.51',42012)
CLIENT = (log.endpoint.HOST,50000)
PREFACE = 'local client="10.137.0.2"\nlocal listeners={["10.137.0.51:42012"]=true}\n'
OBSERVER = log.OBSERVER.with_name('netbsd_socks_observer.lua')


class OfflineEvidence(unittest.TestCase):
    def setUp(self):
        def request(ip,port):
            return dict(event='CONNECT',ts=1000,client=log.endpoint.HOST,client_port=port,
                        proxy=lab.IP,proxy_port=lab.PORT,domain=None,ip=ip,port=18443)
        deny,allow = request(lab.DENIED,50000),request(lab.REMOTE,50001)
        self.events = [dict(event='READY'),deny,dict(deny,event='ERROR',code=2,ms=1),
                       allow,dict(allow,event='OK',code=0,ms=1,bind=lab.NODE.address,bind_port=50432)]

    def test_denial_and_success_are_bound_to_their_own_request(self):
        lab.check_events(list(map(json.dumps,self.events)))
        for index,change in ((2,dict(code=5)),(2,dict(client_port=50001)),
                             (4,dict(ip=lab.DENIED)),(4,dict(proxy_port=lab.PORT+1))):
            events = self.events.copy()
            events[index] = dict(events[index],**change)
            with self.subTest(change=change),self.assertRaises(ValueError):
                lab.check_events(list(map(json.dumps,events)))

    def test_timeout_without_response_is_not_a_denial(self):
        del self.events[2]
        with self.assertRaisesRegex(ValueError,'REP=02'):
            lab.check_events(list(map(json.dumps,self.events)))


def run_lua(program):
    # Fedora may provide only the shared library without the interpreter CLI.
    path = next((name for suffix in ('-5.5','-5.4','5.4','-5.3','5.3')
                 if (name:=ctypes.util.find_library('lua'+suffix))),None)
    if not path:
        raise unittest.SkipTest('Lua 5.3+ required for synthetic NetBSD events')
    lib=c.CDLL(path)
    lib.luaL_newstate.restype=c.c_void_p
    state=c.c_void_p(lib.luaL_newstate())
    if not state:
        raise RuntimeError('lua state')
    try:
        if hasattr(lib,'luaL_openlibs'):
            lib.luaL_openlibs(state)
        else:
            lib.luaL_openselectedlibs(state,-1,0)
        lib.lua_tolstring.restype=c.c_char_p
        if lib.luaL_loadstring(state,program.encode()) or lib.lua_pcallk(state,0,1,0,c.c_ssize_t(0),None):
            raise AssertionError(lib.lua_tolstring(state,-1,None))
        return lib.lua_tolstring(state,-1,None).decode()
    finally:
        lib.lua_close(state)


def bootstrap(command):
    shell,flag,program=shlex.split(command)
    assert (shell,flag)==('/bin/sh','-c')
    return shlex.split(program.splitlines()[-1])[-1]


def decode(frames,listener=True):
    command,source=log.netbsd_observer([LAN])
    header=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,384,1)
    records=b''.join(struct.pack('<IIII',10,i*1000,len(f),len(f))+f for i,f in enumerate(frames))
    program='''
local bytes=("%s"):gsub("..",function(s) return string.char(tonumber(s,16)) end)
local offset=1
local result=""
local source=[==[%s]==]
io.read=function(n)
    assert(n==#source)
    return source
end
local function read_frame(_,n)
    if offset>#bytes then return nil end
    offset=offset+n
    return bytes:sub(offset-n,offset-1)
end
io.write=function(a,b) result=result..a..b end
os.exit=function() error("done") end
io.popen=function(command)
    if command:match("^/usr/sbin/tcpdump ") then return {read=read_frame} end
    local line="root 3proxy 73 4 tcp %s *.*"
    if command:match("-c$") then line="root 3proxy 73 6 tcp 198.51.100.7.40000 192.0.2.10.443" end
    return {lines=function() return string.gmatch(line,"[^\\n]+") end,close=function() return true end}
end
local ok,msg=pcall(function()
''' % ((header+records).hex(),source.decode(),'10.137.0.51.42012' if listener else '10.137.0.50.42012')
    output=run_lua(program+bootstrap(command)+'''
end)
if not ok and not msg:match("done$") then error(msg) end
return result
''')
    return [json.loads(line) for line in output.splitlines()]


class NetBSDObserver(unittest.TestCase):
    def test_domain_lifecycle_without_credentials(self):
        req=domain()
        rows=decode([packet(CLIENT,LAN,flags=SYN),packet(CLIENT,LAN,AUTH),
                     packet(CLIENT,LAN,req,options=True),
                     packet(LAN,CLIENT,address(),ack=100+len(req)),
                     packet(CLIENT,LAN,flags=FIN,seq=130,ack=121)])
        self.assertEqual([r['event'] for r in rows],['READY','CONNECT','OK','FIN','FAIL'])
        self.assertEqual(rows[1]['domain'],'service.test')
        self.assertEqual(rows[2]['ip'],'192.0.2.10')
        self.assertTrue(all(log.valid(r,[LAN]) for r in rows[1:-1]))
        self.assertNotIn('testpass',repr(rows))

    def test_blocked_and_invalid_flow(self):
        req=address('2001:db8::8',80,1)
        rows=decode([packet(CLIENT,LAN,req),packet(CLIENT,LAN,flags=SYN),
                     packet(CLIENT,LAN,domain(b'bad\nname')),packet(CLIENT,LAN,req),
                     packet(LAN,CLIENT,address(code=2),ack=100+len(req))])
        self.assertEqual([r['event'] for r in rows],['READY','CONNECT','ERROR','FAIL'])
        self.assertTrue(all(log.valid(r,[LAN]) for r in rows[1:-1]))
        self.assertIn('BLOCKED',log.render(rows[2]))
        self.assertEqual(decode([],False),[{'event':'FAIL','reason':'listener'}])

    def test_select_node_and_refuse_missing_guest(self):
        opt=log.options(['--system','netbsd','--service','socks'])
        p=log.profiles.NETBSD
        with (patch.object(log.firewall_os,'current',return_value='freebsd'),
              patch.object(p,'load',side_effect=FileNotFoundError)):
            with self.assertRaisesRegex(ValueError,'sys-netbsd'):
                log.resolve(opt)
        target=log.Source('sys-netbsd','netbsd','socks',LAN)
        self.assertEqual(target.label,'[sys-netbsd/NetBSD/socks]')
        command,data=log.observer_command(target,[LAN])
        self.assertTrue(data.startswith(PREFACE.encode()))
        self.assertTrue(data.endswith(OBSERVER.read_bytes()))
        subprocess.run(['sh','-n'],input=shlex.split(command)[-1],text=True,check=True)

    def test_ssh_argument_stays_short_even_with_eight_listeners(self):
        for count in (1,8):
            listeners=[(LAN.ip,LAN.port+i) for i in range(count)]
            command,source=log.netbsd_observer(listeners)
            self.assertLess(len(command.encode()),1024)
            self.assertNotIn('tcpdump -p',command)
            self.assertIn(log.socks_observer.expression(CLIENT[0],listeners).encode(),source)
            self.assertIn(f'io.read({len(source)})',bootstrap(command))

    def test_truncated_input_never_runs_even_a_valid_lua_prefix(self):
        command,_=log.netbsd_observer([LAN])
        result=run_lua('''
local ran=false
io.read=function(n) return "return 1" end
load=function() ran=true end
local ok=pcall(function()
'''+bootstrap(command)+'''
end)
return (ok or ran) and "bad" or "rejected"
''')
        self.assertEqual(result,'rejected')
