"""Private QCOW2 fixtures. No production paths, libvirt or guest boot."""
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import rehearsal_chain as chain


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(chain, 'BUILD', self.root))
        self.snapshot = self.root/'snapshot'
        self.work = self.root/'work'
        self.snapshot.mkdir(mode=0o700)
        self.work.mkdir(mode=0o700)
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected command')))

    def test_require_private_empty_directory_and_real_owner(self):
        args = (self.snapshot, self.work, self.snapshot/'A', self.snapshot/'B')
        with patch.object(chain.os, 'geteuid', return_value=0), self.assertRaises(ValueError):
            chain.prepare(*args)
        self.work.chmod(0o755)
        with self.assertRaises(ValueError):
            chain.prepare(*args)
        self.work.chmod(0o700)
        existing = self.work/'active.qcow2'
        existing.write_bytes(b'preserve')
        with self.assertRaises(ValueError):
            chain.prepare(*args)
        self.assertEqual(existing.read_bytes(), b'preserve')

    def test_never_follow_or_truncate_destination(self):
        target = self.snapshot/'file'
        target.write_bytes(b'preserve')
        (self.work/'base.qcow2').symlink_to(target)
        fd = os.open(self.work, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self.assertRaises(FileExistsError):
            chain._new(fd, 'base.qcow2')
        self.assertEqual(target.read_bytes(), b'preserve')

    def test_standalone_header_rejects_external_data_snapshots_and_unknown_extensions(self):
        path = self.snapshot/'disk'
        block = bytearray(chain.CLUSTER)
        struct.pack_into('>4sIQIIQI', block, 0, b'QFI\xfb', 3, 0, 0, 16, chain.SIZE, 0)
        struct.pack_into('>I', block, 100, 112)
        path.write_bytes(block)
        self.assertEqual(chain._header(path)[2], chain.SIZE)
        for offset, value in [(15, 128), (19, 1), (35, 1), (63, 1), (79, 1),
                              (79, 2), (79, 4), (87, 1), (95, 1), (112, 0x44)]:
            changed = block.copy()
            changed[offset] = value
            path.write_bytes(changed)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                chain._header(path)


@unittest.skipUnless(shutil.which('qemu-img') and os.getuid() != 0, 'unprivileged qemu-img required')
class PrivateImages(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        snapshot, self.work = root/'copy', root/'work'
        self.work.mkdir(mode=0o700)
        snapshot.mkdir(mode=0o700)
        saved = snapshot/'saved/primary'
        saved.mkdir(parents=True, mode=0o700)
        base, self.upper = saved/'base.qcow2', saved/'disk.qcow2'
        self.old = root/'not-accessible.qcow2'
        original, candidate = snapshot/'original.qcow2', snapshot/'candidate.qcow2'
        receipt = root/'sha256'
        for key, value in dict(BUILD=root, FREEBSD_BASE=self.old, SIZE=2<<20, RECEIPT=receipt).items():
            self.enterContext(patch.object(chain, key, value))
        self.args = (snapshot, self.work, original, candidate)

        def image(*args):
            subprocess.run(['qemu-img', *args], check=True, timeout=15, stdin=subprocess.DEVNULL)

        raw = root/'seed'
        raw.write_bytes(b'A'*(2<<20))
        image('convert', '-q', '-f', 'raw', '-O', 'qcow2', raw, self.old)
        image('create', '-q', '-f', 'qcow2', '-b', self.old, '-F', 'qcow2', self.upper)
        image('convert', '-q', '-f', 'qcow2', '-O', 'qcow2', self.upper, original)
        raw.write_bytes(b'B'*(1<<20) + bytes(1<<20))
        image('convert', '-q', '-f', 'raw', '-O', 'qcow2', raw, candidate)
        self.old.rename(base)
        receipt.write_text(chain.qcow.digest(base))
        manifest = {}
        for file in (base, self.upper):
            manifest['primary/'+file.name] = dict(size=file.stat().st_size, sha256=chain.qcow.digest(file),
                                                 stamp=list(chain.qcow.stamp(file)))
        self.record = snapshot/'local.json'
        self.record.write_text(json.dumps(manifest))
        for path in (base, self.upper, self.record, original, candidate):
            path.chmod(0o600)

    def test_local_backing_only_and_both_disk_comparisons(self):
        self.assertFalse(self.old.exists())
        run = subprocess.run
        with patch.object(subprocess, 'run', wraps=run) as commands:
            chain.prepare(*self.args)
        invoked = [list(map(str, c.args[0])) for c in commands.call_args_list]
        self.assertFalse(any(str(self.upper) in cmd or str(self.old) in cmd for cmd in invoked))
        self.assertEqual([cmd[-2:] for cmd in invoked if cmd[1]=='compare'],
                         [[str(self.work/'active.qcow2'), str(self.args[2])],
                          [str(self.work/'spare.qcow2'), str(self.args[3])]])
        for name in ('base.qcow2', 'active.qcow2', 'spare.qcow2'):
            self.assertEqual(stat.S_IMODE((self.work/name).stat().st_mode), 0o600)
        for name in ('active.qcow2', 'spare.qcow2'):
            chain._header(self.work/name, self.work/'base.qcow2')
        chain._header(self.upper, self.old)

    def test_wrong_digest_backing_or_external_link_stops_before_qemu(self):
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected command')):
            with patch.object(chain, 'FREEBSD_BASE', self.old.with_suffix('.other')), self.assertRaises(ValueError):
                chain.prepare(*self.args)
            manifest = self.record.read_text()
            data = json.loads(manifest)
            data['primary/disk.qcow2']['sha256'] = '0'*64
            self.record.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                chain.prepare(*self.args)
            self.record.write_text(manifest)
            self.args[3].write_bytes(self.upper.read_bytes())
            with self.assertRaises(ValueError):
                chain.prepare(*self.args)
            self.assertEqual(list(self.work.iterdir()), [])
