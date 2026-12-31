"""Use ordinary temporary files for both disks. No VM, sudo or real state."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import recover_openbsd as recovery
import parallel_route


class Recovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.node = recovery.node
        self.disk = self.root/'sys-openbsd.qcow2'
        self.disk.write_bytes(b'old')
        self.enterContext(patch.multiple(self.node,DISK=self.disk,DIRECTORY=self.root,
                                         CONFIGURED=self.root/'configured.json',BINDING=self.root/'disk.json'))
        self.profile = {'uuid':'test'}
        self.old = dict(inode=str(self.disk.stat().st_ino),primary_uuid='fw',net_uuid='net',
                        lan_peer='lan',wan_peer='wan',receipt='original')
        for path in self.node.CONFIGURED,self.node.BINDING:
            recovery.write_json(path,self.old,replace=False)
        def fake(module,attr,**kw):
            return self.enterContext(patch.object(module,attr,**kw))
        fake(self.node,'load',return_value=self.profile)
        fake(self.node,'binding',side_effect=lambda p:self.read(self.node.BINDING))
        self.present = fake(recovery.runtime,'present',return_value=False)
        self.linked = fake(recovery.runtime,'linked',return_value=False)
        self.attached = fake(recovery.runtime,'attached',return_value=False)
        fake(recovery.access,'identity',side_effect={'sys-net':'net','sys-firewall':'fw'}.__getitem__)
        fake(recovery.parallel_disk,'verify',side_effect=lambda *a,**kw:self.read(self.node.BINDING))
        fake(recovery,'identity',side_effect=lambda p:f'f:{p.stat().st_ino}:1' if p.exists() else '')
        self.verify = fake(recovery,'verify_base',side_effect=lambda h,p:self.assertEqual(h,recovery.qcow.digest(p)))
        self.exchange_count = 0
        self.stage = self.root/'sys-openbsd.before-ffs.a2b3c4d5'
        fake(recovery,'privileged',side_effect=self.command)

    def read(self,path):
        return recovery.firewall_os._read(path)[0]

    @property
    def staging(self):
        return self.stage.with_name(self.stage.name.replace('.before-', '.candidate-'))

    def command(self,command,*args):
        if command=='mktemp':
            self.assertEqual(args,(self.staging.with_suffix('.XXXXXXXX'),))
            self.staging.touch(exist_ok=False)
            return str(self.staging)
        if command=='install':
            self.assertEqual(args[-1],self.staging)
            shutil.copyfile(args[-2],self.staging)
        elif command=='unlink':
            self.assertEqual(args,(self.staging,))
            self.staging.unlink()
        elif command=='sha256sum':
            return recovery.qcow.digest(args[0])
        elif command=='mv' and args[0]=='-nT':
            self.assertEqual(args,('-nT',self.staging,self.stage))
            if not self.stage.exists():
                self.staging.rename(self.stage)
        elif command=='mv':
            self.assertEqual(args,('--exchange','--no-copy','-T',self.stage,self.disk))
            self.exchange_count += 1
            temp=self.root/'exchange'
            self.disk.rename(temp)
            self.stage.rename(self.disk)
            temp.rename(self.stage)
        elif command not in ('sync','restorecon'):
            self.fail(command)

    def candidate(self,folder,*args):
        copy=folder/'disk.qcow2'
        copy.write_bytes(b'new')
        return copy,recovery.qcow.digest(self.disk),recovery.qcow.digest(copy)

    def prepare(self):
        return recovery.stage(self.profile,self.old,*self.candidate(self.root))

    def base_bundle(self):
        self.stage=self.root/'sys-openbsd.before-base.a2b3c4d5'
        self.enterContext(patch.object(self.node,'BUNDLE',self.root/'image'))
        self.node.BUNDLE.mkdir(mode=0o700)
        self.base=self.node.BUNDLE/'base.qcow2'
        self.base.write_bytes(b'pristine')
        self.base.chmod(0o600)
        receipt=({'sha256':recovery.qcow.digest(self.base)},self.old['receipt'])
        self.enterContext(patch.object(self.node,'receipt',return_value=receipt))
        self.enterContext(patch.object(recovery,'prepare',side_effect=AssertionError('unexpected FFS repair')))
        self.enterContext(patch.object(recovery.subprocess,'Popen',side_effect=AssertionError('external process')))
        return self.enterContext(patch.object(recovery.parallel_image,'verify_bundle',return_value=receipt))

    def check_base_registered(self):
        self.assertEqual(self.exchange_count,1)
        self.assertEqual(self.disk.read_bytes(),b'pristine')
        self.assertEqual(self.base.read_bytes(),b'pristine')
        self.assertNotEqual(self.base.stat().st_ino,self.disk.stat().st_ino)
        self.assertEqual(self.stage.read_bytes(),b'old')
        self.assertEqual(str(self.stage.stat().st_ino),self.old['inode'])
        self.assertEqual(self.read(self.node.BINDING),dict(self.old,inode=str(self.disk.stat().st_ino)))
        self.assertFalse(self.node.CONFIGURED.exists())
        self.assertEqual(self.read(self.stage.with_name(self.stage.name+'.configured.json')),self.old)
        self.assertFalse(parallel_route.configured(self.node,self.read(self.node.BINDING),required=False))
        self.assertFalse(recovery.pending().exists())

    def test_from_base_requires_explicit_openbsd_repair(self):
        args=['repair','--node','sys-openbsd']
        self.assertFalse(parallel_route.options(args).from_base)
        self.assertTrue(parallel_route.options([*args,'--from-base']).from_base)
        for invalid in (['repair'],['repair','--node','sys-netbsd'],['repair','--all'],
                        *([act,'--node','sys-openbsd'] for act in ('start','stop','configure','uri','status'))):
            with self.subTest(args=invalid),redirect_stderr(StringIO()),self.assertRaises(SystemExit):
                parallel_route.options([*invalid,'--from-base'])

    def test_from_base_cancel_preserves_original_and_configuration(self):
        self.base_bundle()
        for reply in ('','switch'):
            with self.subTest(reply=reply),patch('builtins.input',return_value=reply) as prompt:
                recovery.repair(self.profile,from_base=True)
                prompt.assert_called_once()
                self.assertEqual(self.exchange_count,0)
                self.assertFalse(self.stage.exists())
                self.assertFalse(recovery.pending().exists())
                self.assertEqual(self.disk.read_bytes(),b'old')
                for path in self.node.BINDING,self.node.CONFIGURED:
                    self.assertEqual(self.read(path),self.old)

    def test_from_base_rejects_foreign_receipt(self):
        verify=self.base_bundle()
        verify.return_value=(verify.return_value[0],'different')
        with patch('builtins.input',return_value='SWITCH'),self.assertRaises(ValueError):
            recovery.repair(self.profile,from_base=True)
        self.assertEqual(self.exchange_count,0)
        self.assertFalse(self.stage.exists())
        self.assertFalse(recovery.pending().exists())
        self.assertEqual(self.read(self.node.CONFIGURED),self.old)

    def test_from_base_requires_service_install_on_next_start(self):
        verify=self.base_bundle()
        with patch('builtins.input',return_value='SWITCH'):
            recovery.repair(self.profile,from_base=True)
        verify.assert_called_with(self.profile)
        self.check_base_registered()

    def test_from_base_resumes_after_exchange_without_second_switch(self):
        self.base_bundle()
        write=recovery.write_json
        def interrupt_binding(path,*args,**kwargs):
            if path==self.node.BINDING:
                self.assertEqual(self.exchange_count,1)
                raise OSError('interrupted')
            write(path,*args,**kwargs)
        with patch('builtins.input',return_value='SWITCH'):
            with patch.object(recovery,'write_json',side_effect=interrupt_binding),self.assertRaisesRegex(OSError,'interrupted'):
                recovery.repair(self.profile,from_base=True)
            self.assertTrue(recovery.pending().is_file())
            self.assertEqual(self.read(self.node.BINDING),self.old)
            with self.assertRaisesRegex(ValueError,'--from-base'):
                recovery.repair(self.profile)
            with patch.object(self.node,'receipt',return_value=({'sha256':'0'*64},self.old['receipt'])), \
                    self.assertRaises(ValueError):
                recovery.repair(self.profile,from_base=True)
            self.assertEqual(self.read(self.node.BINDING),self.old)
            self.assertEqual(self.read(self.node.CONFIGURED),self.old)
            recovery.repair(self.profile,from_base=True)
        self.check_base_registered()

    def test_from_base_resumes_after_removing_configuration_marker(self):
        self.base_bundle()
        write=recovery.write_json
        def interrupt_archive(path,*args,**kwargs):
            if path.name==self.stage.name+'.json':
                self.assertFalse(self.node.CONFIGURED.exists())
                raise OSError('archive interrupted')
            write(path,*args,**kwargs)
        with patch('builtins.input',return_value='SWITCH'):
            with patch.object(recovery,'write_json',side_effect=interrupt_archive), \
                    self.assertRaisesRegex(OSError,'archive interrupted'):
                recovery.repair(self.profile,from_base=True)
            self.assertTrue(recovery.pending().is_file())
            recovery.repair(self.profile,from_base=True)
        self.check_base_registered()

    def test_explicit_node_required(self):
        for args in ([],['--node','sys-netbsd'],['--all'],['--trace-boot']):
            with redirect_stderr(StringIO()),self.assertRaises(SystemExit):
                parallel_route.options(['repair',*args])
        self.assertEqual(parallel_route.options(['repair','--node','sys-openbsd']).node,'sys-openbsd')

    def test_live_and_partial_routes_refused_before_copy(self):
        for state in (self.present,self.linked,self.attached):
            state.return_value=True
            with patch.object(recovery,'prepare') as prepare,self.assertRaises(ValueError):
                recovery.repair(self.profile)
            prepare.assert_not_called()
            state.return_value=False

    def test_no_confirmation_keeps_only_a_private_copy(self):
        with patch.object(recovery,'prepare',side_effect=lambda *a:(*self.candidate(*a),True)),patch('builtins.input',return_value=''):
            recovery.repair(self.profile)
        self.assertEqual(self.disk.read_bytes(),b'old')
        self.assertEqual(self.read(self.node.BINDING),self.old)
        self.assertFalse(recovery.pending().exists())
        copy,=self.root.glob('ffs-*.qcow2')
        self.assertEqual(copy.read_bytes(),b'new')
        self.assertEqual(self.exchange_count,0)

    def test_corrupt_guest_programs_block_switch_despite_clean_ffs(self):
        with patch.object(recovery,'prepare',side_effect=lambda *a:(*self.candidate(*a),False)), \
             patch('builtins.input',return_value='SWITCH') as prompt, self.assertRaisesRegex(ValueError,'--from-base'):
            recovery.repair(self.profile)
        prompt.assert_not_called()
        self.assertEqual(self.disk.read_bytes(),b'old')
        copy,=self.root.glob('ffs-*.qcow2')
        self.assertEqual(copy.read_bytes(),b'new')
        self.assertFalse(recovery.pending().exists())

    def test_clone_checks_source_and_copy_before_rescue(self):
        def copy(args,*,stdout,check,timeout):
            self.assertEqual(args,['sudo','cat','--',str(self.disk)])
            self.assertTrue(check)
            self.assertEqual(timeout,300)
            stdout.write(self.disk.read_bytes())
        with patch.object(shutil,'disk_usage',return_value=shutil.disk_usage(self.root)._replace(free=20*1024**3)), \
             patch.object(recovery.subprocess,'run',side_effect=copy), \
             patch.object(recovery.parallel_image,'validate_image') as validate:
            candidate,digest = recovery.clone(self.root,self.profile,self.old)
            validate.assert_called_once_with(candidate)
            self.assertEqual(candidate.stat().st_mode & 0o777,0o600)
            self.assertNotEqual(candidate.stat().st_ino,self.disk.stat().st_ino)
            self.assertEqual(digest,recovery.qcow.digest(self.disk))
            candidate.unlink()
            with patch.object(recovery,'privileged',return_value='bad'),self.assertRaises(ValueError):
                recovery.clone(self.root,self.profile,self.old)
            validate.assert_called_once()

    def test_failed_ffs_does_not_offer_switch(self):
        with patch.object(self.node,'receipt',return_value=({'host_key':'key'},'digest')), \
             patch.object(recovery,'clone',side_effect=lambda f,*args:self.candidate(f)[:2]), \
             patch('openbsd_rescue.rescue',side_effect=ValueError('bad FFS')), \
             patch('builtins.input') as prompt, self.assertRaisesRegex(ValueError,'bad FFS'):
            recovery.repair(self.profile)
        prompt.assert_not_called()
        self.assertEqual(self.disk.read_bytes(),b'old')
        self.assertFalse(recovery.pending().exists())
        self.assertFalse(self.stage.exists())

    def test_failed_checks_preserve_original(self):
        record=self.prepare()
        self.stage.write_bytes(b'unexpected')
        self.verify.side_effect=ValueError('checksum')
        with self.assertRaisesRegex(ValueError,'checksum'):
            recovery.finish(self.profile,record)
        self.assertEqual(self.disk.read_bytes(),b'old')
        self.assertEqual(self.exchange_count,0)
        self.assertTrue(recovery.pending().exists())

    def test_crash_after_exchange_resumes_without_exchanging_again(self):
        record=self.prepare()
        with patch.object(recovery,'write_json',side_effect=OSError('interrupted')),self.assertRaises(OSError):
            recovery.finish(self.profile,record)
        self.assertTrue(recovery.pending().is_file())
        self.assertEqual(self.read(self.node.BINDING),self.old)
        with patch('builtins.input',return_value='SWITCH'):
            recovery.repair(self.profile)
        self.assertEqual(self.exchange_count,1)
        self.assertEqual(self.disk.read_bytes(),b'new')
        self.assertEqual(self.stage.read_bytes(),b'old')
        for path in self.node.BINDING,self.node.CONFIGURED:
            self.assertEqual(self.read(path),dict(self.old,inode=str(self.disk.stat().st_ino)))
        self.assertFalse(recovery.pending().exists())

    def test_foreign_file_or_registration_stops_exchange(self):
        record=self.prepare()
        with patch.object(recovery,'identity',return_value='f:88888:1'),self.assertRaises(ValueError):
            recovery.finish(self.profile,record)
        recovery.write_json(self.node.CONFIGURED,dict(self.old,receipt='different'))
        with self.assertRaises(ValueError):
            recovery.finish(self.profile,record)
        self.assertEqual(self.exchange_count,0)

    def test_changed_profile_stops_repair(self):
        self.node.load.return_value={'uuid':'other'}
        with self.assertRaises(ValueError):
            recovery.current(self.profile)
