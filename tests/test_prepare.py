"""Private fixture with real QCOW2 and fake system services."""
import hashlib
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('qemu-img'), 'qemu-img required for fixture')
class Prepare(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.images = self.root/'images'
        self.images.mkdir()
        self.disk = self.images/'freebsd-base.qcow2'
        self.log = self.root/'commands'
        (self.root/'scripts').mkdir()
        (self.root/'scripts/development.sh').write_text('netvm_require_development() { return 0; }\n')
        for name in ('install.sh','scripts/prepare_infra.sh','scripts/fetch_freebsd_base.sh',
                     'scripts/firewall_os.py','scripts/locations.py','scripts/state_file.py'):
            shutil.copy(ROOT/name, self.root/name)
        (self.root/'config.env').write_text('''FREEBSD_BASE_IMAGE="$HOME/images/freebsd-base.qcow2"
FREEBSD_URL=https://test.invalid
FREEBSD_XZ=test.xz
''')
        subprocess.run(['qemu-img','create','-q','-f','qcow2',self.root/'base','1M'],check=True)
        archive = lzma.compress((self.root/'base').read_bytes())
        (self.root/'archive').write_bytes(archive)
        fetch = self.root/'scripts/fetch_freebsd_base.sh'
        import re
        fetch.write_text(re.sub('EXPECTED_SHA256="[a-f0-9]+"',
                                f'EXPECTED_SHA256="{hashlib.sha256(archive).hexdigest()}"',fetch.read_text()))
        self.stub('sudo', '''echo "$*" >> "$HOME/commands"
case "$1" in
  python3|tofu|restorecon) exit 0 ;;
  install) cp "${@: -2:1}" "${@: -1}" ;;
  *) exec "$@" ;;
esac''')
        self.stub('ip','echo default')
        self.stub('curl','echo download >> "$HOME/commands"; cp "$HOME/archive" "${@: -1}"')
        self.stub('tofu','exit 99')
        self.stub('restorecon','exit 99')
        self.stub('virsh','''shift 2
case "$1" in
  pool-list) if [[ -f "$HOME/pool" ]]; then echo default; fi ;;
  pool-define-as) touch "$HOME/pool" ;;
  pool-dumpxml) echo "<pool type='dir'><target><path>$HOME/${POOL_DIR:-images}</path></target></pool>" ;;
  vol-path) echo "$HOME/images/freebsd-base.qcow2" ;;
  pool-start|pool-info|pool-refresh|pool-autostart|vol-list) ;;
  *) exit 98 ;;
esac''')

    def stub(self,name,body):
        path = self.root/name
        path.write_text('#!/bin/bash\nset -eu\n'+body+'\n')
        path.chmod(0o700)

    def invoke(self, **args):
        env = dict(os.environ, HOME=str(self.root), PATH=f"{self.root}:/usr/bin:/usr/sbin", **args)
        return subprocess.run([self.root/'install.sh','--prepare-infra'],env=env,
                              cwd=self.root,text=True,capture_output=True)

    def test_repeat_and_tamper(self):
        for _ in range(2):
            r = self.invoke()
            self.assertEqual(r.returncode,0,r.stderr)
        commands = self.log.read_text()
        self.assertEqual(commands.count('download'),1)
        self.assertEqual(commands.count('pool-define-as'),1)
        self.assertNotIn(' apply',commands)
        self.disk.write_bytes(b'changed')
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertEqual(self.disk.read_bytes(),b'changed')

    def test_wrong_pool(self):
        (self.root/'pool').touch()
        self.assertNotEqual(self.invoke(POOL_DIR='wrong').returncode,0)
        self.assertNotIn('download',self.log.read_text())

    def test_untracked_existing_image(self):
        (self.root/'pool').touch()
        self.disk.write_bytes(b'local')
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertEqual(self.disk.read_bytes(), b'local')

    def test_bad_archive(self):
        (self.root/'archive').write_bytes(b'corrupt')
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertFalse(self.disk.exists())
