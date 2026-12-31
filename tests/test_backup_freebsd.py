from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import backup_freebsd as b


class ColdBackup(unittest.TestCase):
    def test_receipt(self):
        log = '[INFO] Закрытый каталог root /var/tmp/netvm-review.aabbccdd\nSHA-256 '+'a'*64+'\n'
        self.assertEqual(b.receipt(log)[1], 'a'*64)
        for bad in (log+log,log+'[FAIL]',log.replace('/var/tmp','/tmp'),''):
            with self.assertRaises(ValueError):
                b.receipt(bad)

    def test_running(self):
        with patch.object(b,'state',return_value='running'), patch.object(b.plan,'run') as invoke:
            with self.assertRaises(ValueError):
                b.backup(Path('/tmp'),'uuid')
            invoke.assert_not_called()

    def test_chain(self):
        with self.assertRaises(ValueError):
            b.verify_chain([{'filename':b.DISK}])
        overlay={'filename':b.DISK,'format':'qcow2','virtual-size':8*1024**3,'full-backing-filename':b.plan.BASE}
        base={'filename':b.plan.BASE,'format':'qcow2'}
        b.verify_chain([overlay,base])
        for disk in (overlay,base):
            with patch.dict(disk,{'format-specific':{'data':{'data-file':'external.raw'}}}),self.assertRaises(ValueError):
                b.verify_chain([overlay,base])

    def test_real_copy(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            disk,base = str(folder/'guest.qcow2'),str(folder/'base.qcow2')
            run = b.plan.run
            run('qemu-img','create','-f','qcow2',base,'32M')
            run('qemu-io','-f','qcow2','-c','write -P 42 0 4096',base)
            run('qemu-img','create','-f','qcow2','-F','qcow2','-b',base,disk,'8G')
            run('qemu-io','-f','qcow2','-c','write -P 23 8192 4096',disk)
            def local(*args):
                self.assertEqual(args[0],'sudo')
                return run(*args[1:])
            with patch.object(b,'state',return_value='shut off'),patch.object(b,'DISK',disk),patch.object(b.plan,'BASE',base),patch.object(b.plan,'run',side_effect=local):
                b.check_disk_chain(running=True)
                b.backup(folder,'uuid')
                with self.assertRaises(subprocess.CalledProcessError):
                    b.backup(folder,'uuid')
            Path(base).unlink()
            run('qemu-io','-f','qcow2','-c','read -P 42 0 4096','-c','read -P 23 8192 4096',str(folder/'standalone.qcow2'))
