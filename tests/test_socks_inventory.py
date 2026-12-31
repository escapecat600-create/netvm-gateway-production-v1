"""Run the actual guest probe against private fixtures with no SSH or privileged commands."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import endpoint
import socks_inventory as inventory
from socks_log import Source


TOOLS = rb"""
uname() { if test "$1" = -r; then echo "$RELEASE"; else echo "$SYSTEM"; fi; }
id() { test "$*" = "-u _netvmproxy" && echo 73; }
pgrep() {
    if test "$SYSTEM" = NetBSD; then
        # The real daemon answered SOCKS and rc status, but pgrep -x missed it.
        test "$*" != "-x -u $OWNER 3proxy" || return 1
        test "$*" = "-u $OWNER 3proxy" || return 2
    else
        test "$*" = "-x -u $OWNER 3proxy" || return 2
    fi
    echo 16
    return "$RESULT"
}
sockstat() {
    if test "$SYSTEM" = NetBSD; then
        test "$*" = "-46nl" || return 2
        echo "$SOCKET"
    else
        test "$*" = "-4 -l" || return 2
        echo "root 3proxy 16 7 tcp4 10.137.0.58:38900 *:*"
    fi
}
netstat() { echo "tcp 0 0 10.137.0.58.38900 *.* LISTEN"; }
fstat() { echo "_netvmproxy 3proxy 16 7* internet stream tcp 0x0 10.137.0.58:38900"; }
sha256() { test "$1" = -q && sha256sum | cut -d ' ' -f 1; }
"""
IP = '10.137.0.58'
PORT = 38900
EP = endpoint.validated(IP,PORT)


def config(wan, *, auth=False):
    mode = ('users "client:CL:private ""value"""\nauth strong\n' if auth else 'auth iponly\n')
    return ('nserver 9.9.9.9\nnscache 65536\ntimeouts 1 5 30 60 180 1800 15 60\ndaemon\n'
            +'\n \t\n'+inventory.logging_block().decode()+mode
            +'deny * * example.test * CONNECT\n'
            +f'allow {"client" if auth else "*"} 10.137.0.2 * * CONNECT\ndeny *\n'
            +f'socks {"-u2 " if auth else ""}-p{PORT} -i{IP} -e{wan}\nflush\n').encode()


class Inventory(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = self.base/'3proxy.cfg'
        self.bin = self.base/'3proxy'
        self.bin.write_bytes(b'\x7fELF\0v3proxy-1.0.6(123)\0more\0' * 3)
        (self.base/'pkg').write_text('#!/bin/sh\ntest "$*" = "query %v 3proxy" && echo 0.9.5_2\n')
        (self.base/'pkg').chmod(0o700)
        self.system,self.release = 'FreeBSD','15.1-RELEASE-p2'
        self.result = 0
        self.socket = "_netvmproxy 3proxy 16 7 tcp 10.137.0.58.38900 *.*"
        self.auth = self.enterContext(patch.object(inventory.socks_auth,'load',return_value=None))
        self.enterContext(patch.object(inventory.socks_blocklist,'load',return_value=['example.test']))
        self.spy = self.enterContext(patch.object(inventory.socks_history,'remote',side_effect=self.probe))
        self.replies = []

    def probe(self,ssh,command,source,limit):
        self.assertEqual((ssh,command,limit),(['ssh','example'],f'/bin/sh -s -- {IP} {PORT}',512))
        self.assertNotIn(b'private',source)
        self.assertNotIn(b'example.test',source)
        local = source.replace(b'/usr/local/sbin/',b'./').replace(b'/usr/local/etc/',b'./')
        env = dict(SYSTEM=self.system,RELEASE=self.release,RESULT=str(self.result),SOCKET=self.socket,
                   OWNER='0' if self.system=='FreeBSD' else '73')
        p = subprocess.run(['/bin/sh','-s','--',IP,str(PORT)],cwd=self.base,env=env,input=TOOLS+local,
                           capture_output=True,timeout=4)
        self.assertNotIn(b'private',p.stdout+p.stderr)
        self.assertNotIn(b'example.test',p.stdout+p.stderr)
        self.replies.append(p.stdout)
        return p.returncode,p.stdout

    def inspect(self,node='sys-firewall'):
        target = Source(node,self.system.lower(),'socks',EP)
        return inventory.inspect(['ssh','example'],target)

    def test_strong_primary_and_fresh_digest(self):
        self.cfg.write_bytes(config('10.137.1.2',auth=True))
        self.auth.return_value = dict(user='client',password='private "value"')
        expected = inventory.State('15.1-RELEASE-p2','0.9.5_2','current',True)
        self.assertEqual(self.inspect(),expected)
        self.auth.assert_called_once_with(EP)
        self.assertEqual(self.inspect(),expected)
        self.assertNotEqual(*self.replies)
        self.auth.return_value = None
        self.assertEqual(self.inspect().configuration,'drift')

    def test_additional_guests_use_own_wan_and_iponly(self):
        for system,release,wan in [('OpenBSD','8.0','10.137.2.2'),('NetBSD','11.1','10.137.3.2')]:
            self.system,self.release = system,release
            for status,content in [('current',config(wan)),('legacy',config(wan).replace(inventory.logging_block(),b'')),
                                   ('drift',config('10.137.1.2'))]:
                with self.subTest(system=system,status=status):
                    self.cfg.write_bytes(content)
                    self.assertEqual(self.inspect('sys-'+system.lower()),inventory.State(release,'1.0.6',status,True))
        self.auth.assert_not_called()

    def test_pid_and_exact_listener_required_even_if_rc_finds_a_candidate(self):
        self.system,self.release = 'NetBSD','11.1'
        self.cfg.write_bytes(config('10.137.3.2'))
        good = self.socket
        self.assertTrue(self.inspect('sys-netbsd').running)
        for other in ('',good.replace('3proxy','3proxy-other'),good.replace('16','17'),
                      good.replace('38900','38901'),good.replace('tcp','udp'),good+'\n'+good):
            with self.subTest(other=other):
                self.socket = other
                self.assertFalse(self.inspect('sys-netbsd').running)
        self.socket = good
        self.result = 1
        self.assertFalse(self.inspect('sys-netbsd').running)

    def test_stopped_and_unknown_process_status(self):
        self.system,self.release = 'OpenBSD','8.0'
        self.cfg.write_bytes(config('10.137.1.2'))
        self.result = 1
        self.assertEqual(self.inspect(),inventory.State('8.0','1.0.6','current',False))
        self.result = 2
        with self.assertRaises(ValueError):
            self.inspect()

    def test_refuse_ambiguous_binary_and_symlink(self):
        self.cfg.write_bytes(config('10.137.1.2'))
        self.system,self.release = 'OpenBSD','8.0'
        self.bin.write_bytes(b'3proxy-1.0.6\x003proxy-1.0.8')
        with self.assertRaises(ValueError):
            self.inspect()
        self.bin.unlink()
        self.bin.symlink_to(self.cfg)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_untrusted_reply_is_not_echoed(self):
        self.spy.side_effect = None
        for line in (b'OpenBSD 8.0 1.0.6 1 ',b'FreeBSD 15.1 1.0.6 0 \x1bprivate'):
            self.spy.return_value = (0,line+b'a'*64+b'\n')
            with self.assertRaises(ValueError) as err:
                self.inspect()
            self.assertNotIn('private',str(err.exception))

    def test_only_one_complete_logging_block(self):
        block = inventory.logging_block()
        self.assertEqual(len(block.splitlines()),3)
        self.assertTrue(block.endswith(b'\n'))
        for malformed in (b'',block*2,block.replace(b'rotate',b'# rotate'),block.rstrip()):
            with self.assertRaises(ValueError):
                inventory.logging_block(malformed)
