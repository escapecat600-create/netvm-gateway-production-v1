"""Use a private project, fake procfs and dummy libvirt paths."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import storage_report as storage


class StorageReport(unittest.TestCase):
    def setUp(self):
        private = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = private/'hidden project'
        self.build = self.root/'build'
        self.home = self.root/'hidden-home'
        self.proc = private/'proc'
        self.mounts = self.proc/'self/mountinfo'
        self.swaps = self.proc/'swaps'
        self.mounts.parent.mkdir(parents=True)
        self.home.mkdir(parents=True)
        self.enterContext(patch.object(storage,'ROOT',self.root))
        self.enterContext(patch.object(storage,'PROC',self.proc))
        self.enterContext(patch.dict(os.environ,HOME=str(self.home)))
        self.enterContext(patch.multiple(storage.locations,**{
            name:self.root/'images'/getattr(storage.locations,name).name
            for name in ('FREEBSD_BASE','FREEBSD_DISK','FREEBSD_SEED','ALPINE_DISK','SYSTEM_STATE')}))
        self.swaps.write_text('Filename Type Size Used Priority\n')
        mounts = {'/':'overlay','/run':'autofs','/var':'nfs4',self.build:'tmpfs',
                  self.root/'infra':'btrfs',self.root/'images':'xfs'}
        self.mounts.write_text(''.join(
            '10 1 0:7 / '+str(path).replace(' ',r'\040')+' rw - '+fs+' /dev/hidden-device rw\n'
            for path,fs in mounts.items()))

    def test_only_proc_read_and_only_cache_dirs_scanned(self):
        image = 'alpine-3.25.1-x86_64-cloudinit-r0.qcow2'
        digest = 'b'*64
        stages = self.build/'sys-net-stages'
        for path in (self.build/(image+'.verified')/image, self.build/f'freebsd-{digest}.sha256',
                     stages/digest/'sys-net.qcow2', self.build/'logs/hidden.log',
                     self.root/'infra/terraform.tfstate', self.home/'.ssh/hidden-key',
                     storage.locations.ALPINE_DISK, self.root/'.hardware-profiles'/digest):
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text('hidden Wi-Fi SSID and password')
        self.swaps.write_text(self.swaps.read_text()+'/dev/hidden-swap partition 512 0 -2\n')
        path_open = Path.open
        def guarded_open(path,*args,**kwargs):
            self.assertIn(path,(self.mounts,self.swaps))
            return path_open(path,*args,**kwargs)
        with patch.object(Path,'open',guarded_open), patch.object(os,'scandir',wraps=os.scandir) as scan:
            with redirect_stdout(StringIO()) as out:
                storage.report()
            self.assertEqual({entry.args[0] for entry in scan.call_args_list},{self.build,stages})
        report = out.getvalue()
        for text in ('./infra/terraform.tfstate  есть [btrfs]','sys-net.qcow2  есть [xfs]',
                     '~/.ssh  есть [overlay]','./build/logs  есть [tmpfs]','Swap — включён',
                     'не гарантирует','не проверено [nfs4]','не проверено [autofs]'):
            self.assertIn(text,report)
        self.assertEqual(report.count('есть × 1 [tmpfs]'),3)
        for secret in ('hidden',digest,str(self.root),image,'/dev/'):
            self.assertNotIn(secret,report)

    def test_inaccessible_unknown_or_missing_do_not_imply_absence(self):
        mounts = storage.filesystems()
        self.assertEqual(storage.metadata(self.build,mounts)[0],'нет, ФС родителя')
        with patch.object(os,'access',return_value=False):
            self.assertEqual(storage.metadata(self.root,mounts)[0],'закрыто')
        self.assertEqual(storage.swap_status(),'активных областей нет')
        self.swaps.write_text('invalid\n')
        self.mounts.write_text('invalid\n')
        self.assertEqual(storage.swap_status(),'не удалось определить')
        with patch.object(Path,'lstat',side_effect=AssertionError('unexpected probe')):
            self.assertEqual(storage.metadata(self.root,storage.filesystems())[:2],('не проверено','?'))
            for fs in ('nfs','autofs','fuse.sshfs'):
                self.assertEqual(storage.metadata(self.root,{Path('/'):fs})[:2],('не проверено',fs))
        with patch.object(Path,'open',side_effect=PermissionError()):
            self.assertEqual(storage.swap_status(),'не удалось определить')
            self.assertEqual(storage.filesystems(),{})

    def test_swap_type_without_exposing_devices(self):
        header=self.swaps.read_text()
        self.swaps.write_text(header+'/dev/zram0 partition 512 0 100\n')
        self.assertIn('только zram',storage.swap_status())
        self.swaps.write_text(self.swaps.read_text()+'/hidden file 512 0 -2\n')
        self.assertIn('вне zram',storage.swap_status())
        self.assertNotIn('hidden',storage.swap_status())
        self.swaps.write_text(header+'invalid\n')
        self.assertEqual(storage.swap_status(),'не удалось определить')

    def test_cache_refuses_foreign_and_symlinked_directories(self):
        mounts = storage.filesystems()
        with patch.object(os,'scandir',side_effect=AssertionError('unexpected scan')):
            with patch.object(os,'getuid',return_value=-1):
                self.assertIn('не проверен',storage.cache(self.root,'.*',None,mounts))
            self.build.symlink_to(self.home,target_is_directory=True)
            self.assertIn('ссылка',storage.cache(self.build/'sys-net-stages','.*',None,mounts))

    def test_cli_isolated_no_logger_no_bytecode_no_setup(self):
        cmd = shutil.copy(ROOT/'netvm',self.root)
        scripts = self.root/'scripts'
        scripts.mkdir()
        (scripts/'run_log.py').write_text('raise SystemExit(90)\n')
        (scripts/'locations.py').write_text(
            'import sys\nassert sys.flags.isolated and sys.flags.dont_write_bytecode\n'
            'from pathlib import Path\n'
            'FREEBSD_BASE = OPENBSD_BASE = FREEBSD_DISK = FREEBSD_SEED = ALPINE_DISK = SYSTEM_STATE = Path("/var/mock")\n')
        source = (ROOT/'scripts/storage_report.py').read_text()
        (scripts/'storage_report.py').write_text(source.replace("PROC = Path('/proc')",f"PROC = Path({str(self.proc)!r})"))
        before = set(self.root.rglob('*'))
        for args,code in [(('storage',),0),(('--debug','storage'),0),(('storage','hidden-argument'),2)]:
            result = subprocess.run([cmd,*args],text=True,capture_output=True,timeout=10,
                                    env={'PATH':os.environ['PATH'],'HOME':str(self.home)},cwd=self.home)
            self.assertEqual(result.returncode,code,result.stderr)
            self.assertNotIn('hidden',result.stdout+result.stderr)
            if code==0:
                self.assertIn('Swap — активных областей нет',result.stdout)
            self.assertEqual(before,set(self.root.rglob('*')))
