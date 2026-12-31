"""Run only the offline doas file transformation, under a temporary etc directory."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT/'scripts/alpine_guest_setup.sh').read_text()
START = SCRIPT.index('configure_doas() (')
END = SCRIPT.index('\nconfigure_doas /etc',START)
RULE = b'permit nopass alpine as root cmd /usr/local/sbin/netvm-wifi args\n'
WHEEL = b'permit nopass :wheel\n'


class AlpineDoas(unittest.TestCase):
    def setUp(self):
        self.etc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.etc/'doas.d'
        self.directory.mkdir(mode=0o750)
        self.directory.chmod(0o750)
        self.main = self.etc/'doas.conf'
        self.main.write_bytes(b'# Alpine defaults\n\n# permit persist :wheel\n')
        self.main.chmod(0o640)
        self.wheel = self.directory/'wheel.conf'
        self.wheel.write_bytes(WHEEL)
        self.wheel.chmod(0o644)

    def convert(self,success=True):
        # Only simulate uid/gid, retaining actual modes, hard links and file bodies.
        source = """set -eu
stat() {
    case "$2" in
        %u:%g:%a) command stat -c "0:0:%a" "$3" ;;
        %u:%g:%a:%h) command stat -c "0:0:%a:%h" "$3" ;;
        *) exit 2 ;;
    esac
}
"""+SCRIPT[START:END]+'\nconfigure_doas "$1"\n'
        result = subprocess.run(['/bin/sh','-c',source,'setup',str(self.etc)],capture_output=True,timeout=5)
        if success:
            self.assertEqual(result.returncode,0,result.stderr)
        else:
            self.assertNotEqual(result.returncode,0)

    def test_only_exact_wheel_policy_removed_and_both_sources_synced(self):
        self.convert()
        self.assertEqual([p.name for p in self.directory.iterdir()],['netvm.conf'])
        for path in (self.main,self.directory/'netvm.conf'):
            self.assertEqual(path.read_bytes(),RULE)
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(path.stat().st_nlink,1)
        self.assertIn('doas -C /etc/doas.conf\n',SCRIPT)
        self.assertIn('doas -C /etc/doas.d/netvm.conf\n',SCRIPT)
        self.assertIn('/usr/bin/doas -n /bin/true',(ROOT/'scripts/stack_client.sh').read_text())

    def test_empty_directory_is_supported(self):
        self.wheel.unlink()
        self.convert()
        self.assertEqual((self.directory/'netvm.conf').read_bytes(),RULE)

    def test_unknown_entries_including_hidden_files_fail_before_mutation(self):
        previous = self.main.read_bytes()
        for name in ('override.conf','.hidden.conf','netvm.conf','unknown'):
            with self.subTest(name=name):
                other = self.directory/name
                other.write_bytes(b'other')
                self.convert(False)
                self.assertEqual(other.read_bytes(),b'other')
                self.assertEqual(self.wheel.read_bytes(),WHEEL)
                self.assertEqual(self.main.read_bytes(),previous)
                other.unlink()

    def test_reject_modified_active_policy_and_inexact_wheel_rule(self):
        self.main.write_bytes(b'# comment\npermit nopass :wheel\n')
        self.convert(False)
        self.assertEqual(self.wheel.read_bytes(),WHEEL)
        self.main.write_bytes(b'# no grants\n')
        for bad in (WHEEL+b'\n',WHEEL.rstrip(),WHEEL+RULE,b'other\n'):
            self.wheel.write_bytes(bad)
            self.convert(False)
            self.assertEqual(self.wheel.read_bytes(),bad)
            self.assertEqual(self.main.read_bytes(),b'# no grants\n')

    def test_refuse_links_and_insecure_modes(self):
        for path in (self.main,self.wheel,self.directory):
            with self.subTest(path=path):
                original = path.stat().st_mode & 0o777
                path.chmod(0o777)
                self.convert(False)
                path.chmod(original)
                other = path.rename(self.etc/'target')
                path.symlink_to(other)
                self.convert(False)
                self.assertTrue(path.is_symlink())
                path.unlink()
                other.rename(path)
                if path.is_file():
                    second = self.etc/'another'
                    second.hardlink_to(path)
                    self.convert(False)
                    second.unlink()
        self.assertEqual(self.wheel.read_bytes(),WHEEL)
