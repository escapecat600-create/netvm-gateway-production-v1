"""Exercise the BSD installer on a private tree, without privileged operations."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1]/'scripts/socks_log_dir.sh'
# The test host provides GNU stat. Store the simulated BSD uid/gid separately.
STUBS = r"""
uname() { echo "$os"; }
id() {
    case "$1:${2-}" in
        -u:) echo 0 ;;
        -u:_netvmproxy|-g:_netvmproxy) echo 52 ;;
        -gn:_netvmproxy) echo _netvmproxy ;;
        *) exit 1 ;;
    esac
}
chown() { echo "$1" >owner; }
stat() {
    case "$2" in
        %u) echo 0 ;;
        %Lp) command stat -c %a "$3" ;;
        %u:%g:%Lp) echo "$(cat owner):$(command stat -c %a "$3")" ;;
        %u:%l) echo "$(cut -d : -f 1 owner):$(command stat -c %h "$3")" ;;
        *) exit 1 ;;
    esac
}
"""


class Directory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.root/'var/log/netvm-socks'
        self.directory.parent.mkdir(parents=True)
        self.owner = self.root/'owner'
        self.owner.write_text('0:0\n')
        self.log = self.directory/'socks.log.2026.12.31-10'

    def apply(self, *args, system='OpenBSD', ok=True):
        body = SCRIPT.read_text().replace('/var', './var')
        result = subprocess.run(['/bin/sh','-s','--',*args],cwd=self.root,text=True,timeout=4,
                                input=STUBS+body,env=dict(os.environ,os=system),capture_output=True)
        self.assertEqual(result.returncode==0,ok,result.stderr)

    def test_check_creation_and_retry(self):
        for system, owner in [('FreeBSD','0:0'),('OpenBSD','52:52'),('NetBSD','52:52')]:
            self.owner.write_text('0:0\n')
            self.apply('--check',system=system)
            self.assertFalse(self.directory.exists())
            self.apply(system=system)
            self.assertEqual(self.directory.stat().st_mode & 0o7777,0o700)
            self.assertEqual(self.owner.read_text().strip(),owner)
            self.log.write_text('sample')
            self.apply('--check',system=system)
            self.apply(system=system)
            self.assertEqual(self.log.read_text(),'sample')
            self.log.unlink()
            self.directory.rmdir()

    def test_refuse_unsafe_entries_and_permissions(self):
        self.directory.mkdir(mode=0o700)
        self.apply()  # retry between mkdir and chown
        self.assertEqual(self.owner.read_text(),'52:52\n')
        self.directory.chmod(0o750)
        self.apply(ok=False)
        self.directory.chmod(0o700)
        self.log.symlink_to('absent')
        self.apply('--check',ok=False)
        self.log.unlink()
        self.log.hardlink_to(self.owner)
        self.apply(ok=False)
        self.log.unlink()
        os.mkfifo(self.log)
        self.apply(ok=False)
        self.log.unlink()
        (self.directory/'.unexpected').touch()
        self.apply(ok=False)

    def test_refuse_link_and_writable_parent(self):
        self.directory.symlink_to(self.root)
        self.apply(ok=False)
        self.directory.unlink()
        self.directory.parent.chmod(0o775)
        self.apply(ok=False)
        self.assertFalse(self.directory.exists())
