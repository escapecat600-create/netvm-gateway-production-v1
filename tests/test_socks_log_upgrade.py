"""Exercise the guest-side transaction against files and fake BSD utilities."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from jinja2 import Template

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT/'scripts/socks_log_upgrade.sh').read_text()
DIRECTORY = (ROOT/'scripts/socks_log_dir.sh').read_text()
TEMPLATE = (ROOT/'services/socks/3proxy.cfg.j2').read_text()
BLOCK = TEMPLATE[TEMPLATE.index('log /var/log/'):].split('{%')[0]
IP = '10.137.0.44'
PORT = '43575'

TOOLS = r'''
id() {
    if test "$#" -eq 1; then echo 0
    elif test "$1" = -gn; then echo _netvmproxy
    else echo 33; fi
}
uname() { echo "$SYSTEM"; }
stat() {
    owner=33
    if test "$SYSTEM" = FreeBSD; then owner=0; fi
    if test "$2" = %u; then echo 0
    elif test "$2" = %Lp; then echo 755
    elif test "$2" = %u:%g:%Lp; then echo "$owner:$owner:700"
    elif test "$2" = %u:%l; then echo "$owner:1"
    elif test "$3" = .; then echo 0:700
    elif test "$SYSTEM" = FreeBSD; then echo "0:0:1:${MODE:-600}"
    else echo "0:33:1:${MODE:-640}"; fi
}
pgrep() {
    if test "$SYSTEM" = NetBSD; then
        test "$*" = "-u 33 3proxy" || return 1
    fi
    echo 16
}
sha256() { echo "${DIGEST:-fixture}"; }
npfctl() { echo "# filtering: active"; echo netvm_normalize; }
netstat() { echo "tcp 0 0 10.137.0.44.43575 *.* LISTEN"; }
fstat() {
    echo "_netvmproxy 3proxy 16 7* internet stream extra tcp 0x0 10.137.0.44:43575"
    echo "_netvmproxy 3proxy 16 8* internet stream tcp 0x0 10.137.0.44:43575 --> 10.137.0.2:5012"
}
sockstat() {
    if test "$SYSTEM" = NetBSD; then
        echo "_netvmproxy 3proxy ${PID:-16} 7 tcp 10.137.0.44.${BIND:-43575} *.*"
    else
        echo "root 3proxy 16 7 tcp4 10.137.0.44:${BIND:-43575} *:*"
    fi
}
chown() { :; }
sleep() { :; }
sync() { :; }
'''
RC = '''#!/bin/sh
# Managed by NetVM.
# sha256 -q /etc/npf.conf = 'fixture'
echo "private service output"
case "$1" in
    status|check) test -f running ;;
    stop) echo stop >>calls; rm running ;;
    start)
        echo start >>calls
        if grep -q '^log ' proxy.cfg; then
            case "$FAULT" in
                start) exit 1 ;;
                hup) kill -HUP "$PPID"; exit 1 ;;
                missing) ;;
                *) touch "var/log/netvm-socks/socks.log.$(date +%Y.%m.%d-%H)" ;;
            esac
        fi
        touch running ;;
    *) exit 2 ;;
esac
'''


class Upgrade(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.script = (SCRIPT.replace('/usr/local/etc/3proxy.cfg','proxy.cfg')
                       .replace('/var/log/netvm-socks/socks.log','var/log/netvm-socks/socks.log')
                       .replace('/etc/rc.d/netvmproxy','./netvmproxy')
                       .replace('timeout -','./timeout -').replace('rcctl -','./rcctl -'))
        # A shell function would close fd 3 in the parent during the HUP trap.
        # Like the guest tools, the fixtures run in a separate process.
        for name,body in (
            ('timeout','test "$1 $2 $3 $4" = "-f 20 service 3proxy" || exit 124\nexec ./netvmproxy "${5#one}"'),
            ('rcctl','exec ./netvmproxy "$2"')):
            (self.base/name).write_text('#!/bin/sh\n'+body+'\n')
            (self.base/name).chmod(0o700)
        (self.base/'var/log').mkdir(parents=True)
        (self.base/'logging.conf').write_text(BLOCK.replace('/var/log','var/log'))
        (self.base/'socks_log_dir.sh').write_text(TOOLS+DIRECTORY.replace('/var','var'))
        (self.base/'socks_listener.sh').write_bytes((ROOT/'scripts/socks_listener.sh').read_bytes())
        (self.base/'netvmproxy').write_text(RC)
        (self.base/'netvmproxy').chmod(0o700)
        (self.base/'running').touch()
        self.cfg = self.base/'proxy.cfg'
        self.backup = self.base/'old-3proxy.cfg'
        self.calls = self.base/'calls'
        self.render()

    def render(self, strong=False):
        auth = dict(netvm_socks_user='fixture',netvm_socks_password=' spaces:$"\\@#') if strong else {}
        self.expected = Template(TEMPLATE.replace('/var/log','var/log'),keep_trailing_newline=True).render(
            upstream_dns='9.9.9.9',allow_direct_dns=False,lan_ip=IP,socks_port=PORT,
            wan_ip='10.137.1.2',netvm_socks_deny=['example.test','192.0.2.0/24'],**auth)
        self.old = self.expected.replace(BLOCK.replace('/var/log','var/log'),'')
        self.cfg.write_text(self.old)

    def invoke(self, expected, system='FreeBSD', check=False, **variables):
        result = subprocess.run(['sh','-c',TOOLS+self.script,'upgrade',system.lower(),IP,PORT,
                                 *(['--check'] if check else [])], cwd=self.base, timeout=5,
                                env={'SYSTEM':system,**variables},stdin=subprocess.DEVNULL,
                                capture_output=True,text=True)
        self.assertEqual((result.stdout,result.stderr),(expected+'\n',''))
        self.assertEqual(result.returncode,int(expected in ('ROLLED_BACK','FAILED')))

    def success(self, system):
        self.invoke('READY',system,check=True)
        self.assertFalse((self.base/'var/log/netvm-socks').exists() or self.calls.exists() or self.backup.exists())
        self.invoke('APPLIED',system)
        block = BLOCK.replace('/var/log','var/log')
        self.assertEqual(self.cfg.read_text(),self.old.replace('daemon\n','daemon\n'+block))
        self.assertEqual(self.backup.read_text(),self.old)
        self.assertEqual(self.backup.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.cfg.stat().st_mode & 0o777,0o600 if system=='FreeBSD' else 0o640)
        self.invoke('UNCHANGED',system,check=True)
        self.cfg.write_text(self.expected)
        self.invoke('UNCHANGED',system)
        self.assertEqual(self.calls.read_text(),'stop\nstart\n')

    def test_freebsd_strong(self):
        self.render(True)
        self.success('FreeBSD')

    def test_openbsd(self):
        self.success('OpenBSD')

    def test_netbsd(self):
        self.success('NetBSD')

    def test_rejects_foreign_or_partial_configuration(self):
        for entry in ['log @syslog','logformat "L%T"','rotate 5','include other','daemon','socks -p1234']:
            with self.subTest(entry=entry):
                self.cfg.write_text(self.old+entry+'\n')
                self.invoke('FAILED')
        self.cfg.write_text(self.old)
        self.invoke('FAILED',MODE='644')
        self.invoke('FAILED',BIND='55555')
        self.invoke('FAILED','Linux')
        self.invoke('FAILED','NetBSD',DIGEST='foreign')
        self.invoke('FAILED','NetBSD',PID='17')
        self.invoke('FAILED','NetBSD',BIND='55555')
        (self.base/'var/log/netvm-socks').symlink_to('other')
        self.invoke('FAILED',check=True)
        (self.base/'var/log/netvm-socks').unlink()
        self.cfg.rename(self.base/'other')
        self.cfg.symlink_to('other')
        self.invoke('FAILED')
        self.assertFalse(self.calls.exists() or self.backup.exists())

    def test_rejects_sensitive_fields_and_other_log_paths(self):
        fragment = self.base/'logging.conf'
        original = fragment.read_text()
        for bad in (original.replace('%1-1T','%T'), original.replace('%C','%U'),
                    original.replace('socks.log','elsewhere')):
            fragment.write_text(bad)
            self.invoke('FAILED')
        self.assertEqual(self.cfg.read_text(),self.old)
        self.assertFalse(self.calls.exists() or self.backup.exists())

    def test_configuration_alone_does_not_confirm_logging(self):
        self.cfg.write_text(self.expected)
        self.invoke('FAILED',check=True)
        self.assertFalse(self.calls.exists() or self.backup.exists())

    def test_preserve_prior_backup(self):
        self.backup.write_text('prior')
        self.invoke('FAILED')
        self.assertEqual(self.backup.read_text(),'prior')
        self.assertEqual(self.cfg.read_text(),self.old)
        self.assertFalse(self.calls.exists())

    def test_rollback_on_error_or_hangup(self):
        for system in ('FreeBSD','OpenBSD','NetBSD'):
            for fault in ('start','hup','missing'):
                with self.subTest(system=system,fault=fault):
                    self.invoke('ROLLED_BACK',system,FAULT=fault)
                    self.assertEqual(self.cfg.read_text(),self.old)
                    self.assertTrue((self.base/'running').exists())
                    self.assertEqual(self.backup.read_text(),self.old)
                    self.backup.unlink()
