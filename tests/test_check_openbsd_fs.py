"""Exercise the audit ramdisk protocol without opening a guest disk."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import check_openbsd_fs as audit

LABEL = """16 partitions:
  a: 2227808 64 4.2BSD 2048 16384 12960
  c: 16777216 0 unused
  d: 6291456 2752160 4.2BSD 2048 16384 12960
  e: 4194304 9043616 4.2BSD 2048 16384 12960"""

MOCK = r"""
mount() {
    test "$#" = 0 || exit 1
    echo "$mounts"
}
disklabel() { echo "$label"; }
fsck_ffs() {
    echo "$*" >>calls
    echo "** $2 ($expected_ro)"
    echo "** File system is already $expected_clean"
    echo "** Last Mounted on /"
    for n in $expected_phases; do echo "** Phase $n - Check"; done
    echo "$expected_summary"
    if test "$2" = /dev/rsd0d; then
        echo "$extra"
        return "$expected_rc"
    fi
}
reboot() { echo 'syncing disks... done'; }
"""


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def script(self, *, abort=False, **opts):
        script = 'set -eu\n'+MOCK+'command -v fsck_ffs'+audit.SCRIPT.split('command -v fsck_ffs',1)[1]
        script = script.replace('test -c /dev/rsd0"$part"',':').replace('/tmp/check','./check')
        env = dict(label=LABEL,mounts='/dev/rd0a on / type ffs',expected_phases='1 2 3 4 5',
                   expected_ro='NO WRITE',expected_clean='clean',expected_rc='0',extra='',
                   expected_summary='12 files, 19 used, 267 free (3 frags, 33 blocks, 0.1% fragmentation)')
        calls = self.tmp/'calls'
        calls.write_text('')
        result = subprocess.run(['/bin/sh','-eu'],input=script.encode(),capture_output=True,timeout=5,
                                cwd=self.tmp,env={**env,**opts})
        self.assertEqual(result.returncode==0,not abort,result.stderr)
        self.assertEqual(calls.read_text().splitlines(),[] if abort else [f'-fn /dev/rsd0{p}' for p in 'ade'])
        return result.stdout

    def test_exact_unmounted_partitions_and_all_phases(self):
        self.assertEqual(audit._result(self.script()),dict(a='PASS',d='PASS',e='PASS'))
        for opts in (dict(mounts='/dev/sd0d on /mnt type ffs'),
                     dict(label=LABEL.replace('6291456','6291457')),
                     dict(label=LABEL.replace('9043616','9043600')),
                     dict(label=LABEL.replace('4.2BSD','unused')),
                     dict(label=LABEL.split('  e:')[0]),dict(label=LABEL+'\n  b: 1 4 swap')):
            with self.subTest(opts=opts):
                self.script(abort=True,**opts)

    def test_zero_status_alone_insufficient_and_guest_text_never_reported(self):
        for opts in (dict(expected_phases='1 2 3 5'),dict(expected_phases='1 3 2 4 5'),
                     dict(expected_clean='dirty'),dict(expected_summary=''),dict(expected_ro='WRITE'),
                     dict(expected_rc='8'),dict(extra='file-private SALVAGE? no')):
            with self.subTest(opts=opts):
                console = self.script(**opts)
                self.assertNotIn(b'file-private',console)
                with self.assertRaisesRegex(ValueError,'d=FAIL'):
                    audit._result(console)

    def test_shutdown_and_marker_sequence(self):
        console = self.script()
        for bad in (console.split(b'syncing')[0],console+b'panic:',console+b'NETVM_ERROR_1\n',
                    console.replace(b'FFS d ',b'FFS a '),console.replace(b'NETVM_DONE',b'')):
            with self.assertRaises(ValueError):
                audit._result(bad)

    def test_only_readonly_drives_and_ramdisk_boot(self):
        cmd = audit._command(7)
        self.assertEqual(cmd[cmd.index('-accel')+1],'tcg')
        self.assertEqual(cmd[cmd.index('-nic')+1],'none')
        self.assertEqual(cmd[cmd.index('-boot')+1],'order=d,strict=on')
        self.assertEqual([cmd[i+1] for i,v in enumerate(cmd) if v=='-drive'],
                         ['file=/proc/self/fd/7,if=virtio,format=qcow2,readonly=on',
                          'file=boot.iso,if=ide,index=2,media=cdrom,format=raw,readonly=on'])

    def test_refuse_nonprivate_inputs_and_links(self):
        work = self.tmp/'work'
        work.mkdir(mode=0o700)
        disk = self.tmp/'disk'
        disk.touch(mode=0o600)
        with patch.object(audit,'_session') as run, patch.object(audit.qcow_recovery,'image_info') as info:
            with patch.object(os,'geteuid',return_value=0),self.assertRaises(ValueError):
                audit.check(disk,work)
            disk.chmod(0o644)
            with self.assertRaises(ValueError):
                audit.check(disk,work)
            disk.chmod(0o600)
            with self.assertRaises(ValueError):
                audit.check(disk,self.tmp)
            os.link(disk,self.tmp/'alias')
            with self.assertRaises(ValueError):
                audit.check(disk,work)
            run.assert_not_called()
            info.assert_not_called()
