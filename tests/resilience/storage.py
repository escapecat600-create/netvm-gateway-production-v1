"""Opt-in fault injection for local state, offline recovery and service publication.

All paths belong to temporary fixtures. Only the writer child receives SIGKILL.
A killed process tests restart behavior, not persistence through a physical power cut.
VM, privilege, network and guest OS operations are replaced by test doubles.
"""
from contextlib import chdir
import errno
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'tests')]
import gateway_nodes
import netbsd_service
import parallel_service
import recover_openbsd as recovery
import state_file
import test_openbsd_rescue as ramdisk
import test_openbsd_role as role
import test_qcow_leaks as qcow
import test_recover_openbsd as recovery_fixtures


class Isolated(unittest.TestCase):
    def fixture(self, cls):
        case = cls()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def interrupt(self, operation):
        """Inject a real process death at an explicit callback in the child."""
        pid = os.fork()
        if pid == 0:
            try:
                signal.alarm(10)
                operation(lambda: os.kill(os.getpid(),signal.SIGKILL))
            except BaseException:
                os._exit(91)
            os._exit(92)
        _, status = os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),-signal.SIGKILL,
                         'Дочерний процесс не дошёл до заданной точки прерывания')


class StatePublication(Isolated):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))/'state.json'
        self.old = {'phase':'previous'}
        self.new = {'phase':'next','items':list(range(60))}
        state_file.write_json(self.path,self.old,replace=False)

    def test_partial_json_and_enospc_keep_old_record(self):
        def partial(record,stream,**options):
            stream.write('{"phase":"ne')
            stream.flush()
            raise OSError(errno.ENOSPC,'injected short write')

        with patch.object(state_file.json,'dump',partial), self.assertRaises(OSError) as exc:
            state_file.write_json(self.path,self.new)
        self.assertEqual(exc.exception.errno,errno.ENOSPC)
        self.assertEqual(json.loads(self.path.read_bytes()),self.old)
        self.assertEqual(list(self.path.parent.iterdir()),[self.path])

    def test_kill_before_replace_then_retry(self):
        def write(stop):
            with patch.object(state_file.os,'replace',lambda *args:stop()):
                state_file.write_json(self.path,self.new)
        self.interrupt(write)
        self.assertEqual(json.loads(self.path.read_bytes()),self.old)
        state_file.write_json(self.path,self.new)
        self.assertEqual(json.loads(self.path.read_bytes()),self.new)

    def test_kill_after_replace_never_exposes_partial_json(self):
        def write(stop):
            sync = os.fsync
            def interrupted(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    stop()
                sync(fd)
            with patch.object(state_file.os,'fsync',interrupted):
                state_file.write_json(self.path,self.new)
        self.interrupt(write)
        self.assertEqual(json.loads(self.path.read_bytes()),self.new)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o600)


class OfflineRecovery:
    def setUp(self):
        self.f = self.fixture(recovery_fixtures.Recovery)
        # Keep the libvirt image directory separate from the registration files.
        self.images = self.f.root/'images'
        self.images.mkdir()
        self.f.disk = self.f.disk.rename(self.images/self.f.disk.name)
        self.f.node.DISK = self.f.disk
        self.f.stage = self.images/self.f.stage.name
        self.f.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected command')))

    def base_bundle(self):
        verify = self.f.base_bundle()
        self.f.stage = self.images/self.f.stage.name
        return verify

    def assert_original(self):
        f = self.f
        self.assertEqual(f.disk.read_bytes(),b'old')
        self.assertEqual(str(f.disk.stat().st_ino),f.old['inode'])
        self.assertEqual(f.read(f.node.BINDING),f.old)
        self.assertEqual(f.exchange_count,0)

    def assert_registered(self):
        f = self.f
        new = dict(f.old,inode=str(f.disk.stat().st_ino))
        self.assertEqual(f.disk.read_bytes(),b'new')
        self.assertEqual(f.stage.read_bytes(),b'old')
        self.assertEqual(str(f.stage.stat().st_ino),f.old['inode'])
        self.assertEqual(f.read(f.node.BINDING),new)
        self.assertEqual(f.read(f.node.CONFIGURED),new)
        self.assertFalse(recovery.pending().exists())

    def test_incomplete_journal_never_swaps_disks(self):
        f = self.f
        f.prepare()
        recovery.pending().write_bytes(b'{"binding":')
        with patch('builtins.input',side_effect=AssertionError('unexpected prompt')), self.assertRaises(ValueError):
            recovery.repair(f.profile)
        self.assert_original()
        self.assertEqual(f.stage.read_bytes(),b'new')

    def test_interrupted_journal_publication_synced_before_exchange(self):
        f = self.f
        sync = os.fsync
        def fail(fd):
            if os.path.samestat(os.fstat(fd),f.root.stat()):
                raise OSError(errno.EIO,'pending sync')
            sync(fd)
        with patch.object(state_file.os,'fsync',fail),self.assertRaises(OSError):
            f.prepare()
        self.assert_original()
        self.assertTrue(recovery.pending().exists())
        events = []
        def trace(fd):
            if os.path.samestat(os.fstat(fd),f.root.stat()):
                events.append('journal sync')
            sync(fd)
        def run(cmd,*args):
            if cmd=='mv' and args[0]=='--exchange':
                events.append('exchange')
            return f.command(cmd,*args)
        with (patch.object(state_file.os,'fsync',trace),patch.object(recovery,'privileged',run),
              patch('builtins.input',return_value='SWITCH')):
            recovery.repair(f.profile)
        self.assert_registered()
        self.assertIn('exchange',events)
        self.assertIn('journal sync',events[:events.index('exchange')],
                      'После ошибки fsync журнал нужно закрепить на диске до обмена образов')

    def test_torn_candidate_rejected_before_exchange(self):
        f = self.f
        rec = f.prepare()
        f.stage.write_bytes(b'n')
        def verify(digest,path):
            if recovery.qcow.digest(path)!=digest:
                raise ValueError('incomplete candidate')
        with patch.object(recovery,'verify_base',verify),self.assertRaises(ValueError):
            recovery.finish(f.profile,rec)
        self.assert_original()
        self.assertEqual(f.read(recovery.pending()),rec)

    def test_no_untracked_before_image_when_journal_write_fails(self):
        f = self.f
        with patch.object(recovery,'write_json',side_effect=OSError(errno.ENOSPC,'pending')),self.assertRaises(OSError):
            f.prepare()
        self.assert_original()
        self.assertFalse(f.stage.exists() and not recovery.pending().exists(),
                         'После ENOSPC под именем before-ffs остался незарегистрированный кандидат.')

    def test_kill_before_journal_never_labels_candidate_as_original(self):
        f = self.f
        def stage(stop):
            with patch.object(recovery,'write_json',lambda *args,**kwargs:stop()):
                f.prepare()
        self.interrupt(stage)
        self.assert_original()
        self.assertFalse(recovery.pending().exists())
        self.assertFalse(f.stage.exists())
        self.assertEqual(f.staging.read_bytes(),b'new')

    def test_kill_after_journal_before_candidate_rename_then_resume(self):
        f = self.f
        def stage(stop):
            def write(*args,**kwargs):
                state_file.write_json(*args,**kwargs)
                stop()
            with patch.object(recovery,'write_json',write):
                f.prepare()
        self.interrupt(stage)
        self.assert_original()
        self.assertEqual(f.staging.read_bytes(),b'new')
        self.assertTrue(recovery.pending().exists())
        self.assertFalse(f.stage.exists())
        with patch('builtins.input',return_value='SWITCH'):
            recovery.repair(f.profile)
        self.assertFalse(f.staging.exists())
        self.assert_registered()

    def test_foreign_backup_name_appears_before_candidate_rename(self):
        f = self.f
        def write(*args,**kwargs):
            state_file.write_json(*args,**kwargs)
            f.stage.write_bytes(b'foreign')
        with patch.object(recovery,'write_json',write),self.assertRaises(ValueError):
            record = f.prepare()
            recovery.finish(f.profile,record)
        self.assert_original()
        self.assertEqual(f.stage.read_bytes(),b'foreign')
        self.assertEqual(f.staging.read_bytes(),b'new')
        self.assertTrue(recovery.pending().exists())

    def test_kill_after_binding_then_resume_without_second_exchange(self):
        f = self.f
        rec = f.prepare()
        def write(stop):
            def save(path,*args,**kwargs):
                state_file.write_json(path,*args,**kwargs)
                if path==f.node.BINDING:
                    stop()
            with patch.object(recovery,'write_json',save):
                recovery.finish(f.profile,rec)
        self.interrupt(write)
        self.assertEqual(f.read(recovery.pending()),rec)
        self.assertEqual(f.read(f.node.CONFIGURED),f.old)
        self.assertNotEqual(f.read(f.node.BINDING),f.old)
        with patch('builtins.input',return_value='SWITCH'):
            recovery.repair(f.profile)
        self.assertEqual(f.exchange_count,0,'Повторный процесс снова переставил диски')
        self.assert_registered()

    def test_resume_retries_failed_image_directory_sync_before_registration(self):
        f = self.f
        rec = f.prepare()
        def fail_sync(cmd,*args):
            if cmd=='sync' and self.images in args and f.exchange_count:
                raise OSError(errno.EIO,'directory sync')
            return f.command(cmd,*args)
        with patch.object(recovery,'privileged',fail_sync), self.assertRaises(OSError):
            recovery.finish(f.profile,rec)
        self.assertEqual(f.exchange_count,1)
        self.assertEqual(f.read(recovery.pending()),rec)
        self.assertEqual(f.read(f.node.BINDING),f.old)
        events = []
        def run(cmd,*args):
            if cmd=='sync' and self.images in args:
                events.append('sync')
            return f.command(cmd,*args)
        def save(path,*args,**kwargs):
            if path==f.node.BINDING:
                events.append('binding')
            state_file.write_json(path,*args,**kwargs)
        with patch.object(recovery,'privileged',run),patch.object(recovery,'write_json',save):
            recovery.finish(f.profile,rec)
        self.assert_registered()
        self.assertIn('binding',events)
        self.assertIn('sync',events[:events.index('binding')],
                         'После EIO нужно подтвердить запись каталога образов до новой регистрации')

    def test_kill_after_base_exchange_then_resume_with_unconfigured_guest(self):
        f = self.f
        self.base_bundle()
        def restore(stop):
            def save(path,*args,**kwargs):
                state_file.write_json(path,*args,**kwargs)
                if path.name.endswith('.configured.json'):
                    stop()
            with patch.object(recovery,'write_json',save),patch('builtins.input',return_value='SWITCH'):
                recovery.repair(f.profile,from_base=True)
        self.interrupt(restore)
        self.assertTrue(recovery.pending().exists())
        self.assertEqual(f.read(f.node.CONFIGURED),f.old)
        self.assertEqual(f.disk.read_bytes(),b'pristine')
        with self.assertRaises(ValueError):
            recovery.repair(f.profile,from_base=False)
        with patch('builtins.input',return_value='SWITCH'):
            recovery.repair(f.profile,from_base=True)
        self.assertEqual(f.exchange_count,0)
        self.assertEqual(f.read(f.node.BINDING),dict(f.old,inode=str(f.disk.stat().st_ino)))
        self.assertEqual(f.read(f.root/(f.stage.name+'.configured.json')),f.old)
        self.assertEqual(f.stage.read_bytes(),b'old')
        self.assertEqual(f.disk.read_bytes(),b'pristine')
        self.assertFalse(f.node.CONFIGURED.exists())
        self.assertFalse(recovery.pending().exists())

    def test_resume_rejects_changed_original(self):
        f = self.f
        rec = f.prepare()
        with patch.object(recovery,'write_json',side_effect=OSError('interrupted')),self.assertRaises(OSError):
            recovery.finish(f.profile,rec)
        f.stage.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            recovery.finish(f.profile,rec)
        self.assertEqual(f.read(recovery.pending()),rec)
        self.assertEqual(f.disk.read_bytes(),b'new')
        self.assertEqual(f.stage.read_bytes(),b'changed')
        self.assertEqual(f.read(f.node.BINDING),f.old)

    def test_repair_rejects_guest_active_during_confirmation(self):
        f = self.f
        self.base_bundle()
        def resume_guest(prompt):
            f.present.return_value=True
            return 'SWITCH'
        with patch('builtins.input',side_effect=resume_guest),self.assertRaises(ValueError):
            recovery.repair(f.profile,from_base=True)
        self.assert_original()
        self.assertFalse(recovery.pending().exists())

    def test_configured_record_lost_during_confirmation_aborts(self):
        f = self.f
        self.base_bundle()
        def lose_record(prompt):
            f.node.CONFIGURED.unlink()
            return 'SWITCH'
        with patch('builtins.input',side_effect=lose_record),self.assertRaises((ValueError,FileNotFoundError)):
            recovery.repair(f.profile,from_base=True)
        self.assert_original()
        self.assertFalse(recovery.pending().exists())

    def test_interrupted_first_install_can_recover_from_verified_base(self):
        f = self.f
        verify = self.base_bundle()
        f.node.CONFIGURED.unlink()
        with patch('builtins.input',return_value='SWITCH') as confirm:
            try:
                recovery.repair(f.profile,from_base=True)
            except FileNotFoundError as exc:
                self.assert_original()
                self.assertEqual(Path(exc.filename),f.node.CONFIGURED)
                self.fail('После обрыва первой установки нет configured.json. Возврат к проверенной базе недоступен.')
        verify.assert_called_with(f.profile)
        confirm.assert_called()
        self.assertEqual(f.stage.read_bytes(),b'old')
        self.assertEqual(f.disk.read_bytes(),b'pristine')
        self.assertFalse(f.node.CONFIGURED.exists())
        self.assertFalse((f.root/(f.stage.name+'.configured.json')).exists())
        self.assertFalse(recovery.pending().exists())


class RescueChecks:
    def setUp(self):
        self.f = self.fixture(ramdisk.Ramdisk)
        root = self.f.folder/'mnt'
        (root/'etc/fstab').write_text('123456789abcdef0.d /usr ffs rw,nodev 1 2\n')
        (root/'usr/local/sbin').mkdir(parents=True)
        (root/'usr/local/etc').mkdir()
        (root/'usr/local/etc/3proxy.cfg').write_text('auth iponly\nsocks -p4001 -i10.137.0.77 -e10.137.2.2\n')
        self.proxy = root/'usr/local/sbin/3proxy'

    def test_missing_proxy_cannot_preserve_service_readiness(self):
        self.f.check_script(True)
        self.assertNotIn('GUEST_PROGRAMS_OK',self.f.console)

    def test_zero_length_proxy_cannot_preserve_service_readiness(self):
        self.proxy.touch(mode=0o755)
        self.f.check_script(True)
        self.assertNotIn('GUEST_PROGRAMS_OK',self.f.console,
                         'Исполняемый бит у пустого 3proxy не подтверждает готовность службы')

    def test_proxy_cannot_run_as_root_after_repair(self):
        self.proxy.write_bytes(b'proxy')
        self.proxy.chmod(0o755)
        self.f.check_script(True,failure='proxy-root')
        self.assertNotIn('GUEST_PROGRAMS_OK',self.f.console)

    def test_missing_service_script_prevents_preserving_readiness(self):
        self.proxy.write_bytes(b'proxy')
        self.proxy.chmod(0o755)
        (self.f.folder/'mnt/etc/rc.d/netvmproxy').unlink()
        self.f.check_script(True)
        self.assertNotIn('GUEST_PROGRAMS_OK',self.f.console)

    def test_ffs_check_error_prevents_mount(self):
        calls = self.f.check_script(False,failure='-fn /dev/rsd0d')
        self.assertFalse(any(line.startswith('mount ') for line in calls))
        self.assertNotIn('NETVM_DONE',self.f.console)


class ImageChecks:
    """The real qemu-img checks a sparse synthetic image, never a deployment disk."""
    def setUp(self):
        self.verify = recovery.parallel_disk.verify
        self.f = self.fixture(recovery_fixtures.Recovery)
        f = self.f
        f.disk.unlink()
        subprocess.run(['qemu-img','create','-q','-f','qcow2','-o','cluster_size=65536',
                        str(f.disk),'8G'],check=True,timeout=10)
        f.old['inode'] = str(f.disk.stat().st_ino)
        for path in (f.node.CONFIGURED,f.node.BINDING):
            state_file.write_json(path,f.old)
        self.image = self.fixture(qcow.QcowLeaks)
        self.image.disk = f.disk
        self.popen = subprocess.Popen
        self.enterContext(patch.object(recovery.parallel_disk,'identity',recovery.identity))
        self.enterContext(patch.object(recovery.parallel_disk,'privileged',self.local_qemu))
        self.enterContext(patch.object(recovery.parallel_disk,'verify',self.verify))

    def local_qemu(self,*cmd):
        self.assertIn(cmd[:-1],(('qemu-img','info','-f','qcow2','--output=json'),
                                ('qemu-img','check','-q','-f','qcow2'),
                                ('qemu-img','check','-f','qcow2','--output=json')))
        self.assertEqual(cmd[-1],self.f.disk)
        # base_bundle() forbids all external commands outside this narrow adapter.
        with patch.object(subprocess,'Popen',self.popen):
            return subprocess.check_output(cmd,text=True,timeout=10,stderr=subprocess.PIPE)

    def test_clean_qcow_accepted_without_writes(self):
        f = self.f
        before = recovery.qcow.digest(f.disk)
        self.assertEqual(recovery.current(f.profile),f.old)
        self.assertEqual(recovery.qcow.digest(f.disk),before)

    def test_corrupt_qcow_never_reaches_ffs(self):
        f = self.f
        self.image.inject_leaks(corrupt=True)
        before = recovery.qcow.digest(f.disk)
        with patch.object(recovery,'prepare') as prepare, self.assertRaises(subprocess.CalledProcessError) as err:
            recovery.repair(f.profile)
        self.assertEqual(err.exception.returncode,2)
        prepare.assert_not_called()
        self.assertEqual(recovery.qcow.digest(f.disk),before)
        self.assertFalse(recovery.pending().exists())

    def test_corruption_still_blocks_explicit_switch_from_base(self):
        f = self.f
        self.image.inject_leaks(corrupt=True)
        before = recovery.qcow.digest(f.disk)
        verify = f.base_bundle()
        with patch('builtins.input') as prompt,self.assertRaises(subprocess.CalledProcessError) as err:
            recovery.repair(f.profile,from_base=True)
        self.assertEqual(err.exception.returncode,2)
        verify.assert_not_called()
        prompt.assert_not_called()
        self.assertEqual(recovery.qcow.digest(f.disk),before)
        self.assertFalse(recovery.pending().exists())

    def test_leaks_do_not_relax_normal_start_checks(self):
        f = self.f
        self.image.inject_leaks()
        before = recovery.qcow.digest(f.disk)
        with self.assertRaises(subprocess.CalledProcessError) as err:
            recovery.current(f.profile)
        self.assertEqual(err.exception.returncode,3)
        self.assertEqual(recovery.qcow.digest(f.disk),before)

    def test_leaks_with_bad_report_cannot_allow_switch(self):
        f = self.f
        def inconsistent(*args):
            if args[1]=='check':
                report = dict(filename=str(f.disk),format='qcow2',leaks=1,corruptions=1)
                report['check-errors'] = 0
                raise subprocess.CalledProcessError(3,args,output=json.dumps(report))
            return self.local_qemu(*args)
        with patch.object(recovery.parallel_disk,'privileged',inconsistent),self.assertRaises(ValueError):
            recovery.current(f.profile,from_base=True)

    def test_confirmed_base_switch_keeps_leaking_original_byte_for_byte(self):
        f = self.f
        pristine = f.disk.read_bytes()
        self.image.inject_leaks()
        old = f.disk.read_bytes()
        self.assertNotEqual(pristine,old)
        verify = f.base_bundle()
        f.base.write_bytes(pristine)
        verify.return_value[0]['sha256'] = recovery.qcow.digest(f.base)
        with patch('builtins.input',return_value='SWITCH'):
            recovery.repair(f.profile,from_base=True)
        self.assertEqual(f.exchange_count,1)
        self.assertEqual(f.disk.read_bytes(),pristine)
        self.assertEqual(f.stage.read_bytes(),old)
        self.assertEqual(f.stage.stat().st_ino,int(f.old['inode']))
        self.assertFalse(f.node.CONFIGURED.exists())
        self.assertFalse(recovery.pending().exists())

    def test_leaks_only_offer_safe_recovery_without_touching_original(self):
        f = self.f
        self.image.inject_leaks()
        before = recovery.qcow.digest(f.disk)
        verify = f.base_bundle()
        # The operator cancels. No automatic repair or exchange is permitted.
        with patch('builtins.input',return_value='') as confirm:
            try:
                recovery.repair(f.profile,from_base=True)
            except subprocess.CalledProcessError as exc:
                self.assertEqual(exc.returncode,3)
            self.assertEqual(recovery.qcow.digest(f.disk),before)
            self.assertFalse(recovery.pending().exists())
            self.assertEqual(f.exchange_count,0)
        self.assertTrue(verify.called and confirm.called,
                        'При утечках кластеров без повреждения QCOW2 нет пути к проверке и выбору сохранённой базы')


class Publication:
    """One contract for every registered guest service implementation."""

    def test_foreign_binary_never_adopted(self):
        self.binary.write_bytes(b'unknown')
        self.assert_rejected()
        self.assertEqual(self.binary.read_bytes(),b'unknown')
        self.assertFalse(self.rc.exists())

    def test_altered_partial_publication_is_preserved(self):
        self.interrupt_install()
        self.binary.write_bytes(b'substituted')
        self.assert_rejected()
        self.assertEqual(self.binary.read_bytes(),b'substituted')

    def test_linked_journal_cannot_authorize_adoption(self):
        external = self.root/'foreign'
        external.write_text('NetVM first install\n')
        self.marker.symlink_to(external)
        self.assert_rejected()
        self.assertEqual(external.read_text(),'NetVM first install\n')

    def test_interrupted_first_publish_recoverable(self):
        self.interrupt_install()
        self.assertEqual(self.binary.read_bytes(),self.source.read_bytes())
        self.assertTrue(self.marker.is_file())
        self.assertFalse(self.config.exists())
        self.assertFalse(self.rc.exists())
        # A rebuild on retry may produce new bytes.
        rebuilt = b'rebuilt executable'
        self.retry(rebuilt)
        self.assertEqual(self.binary.read_bytes(),rebuilt)
        self.assertEqual(self.config.read_bytes(),(self.root/'3proxy.cfg').read_bytes())
        self.assertTrue(self.rc.is_file())

    def test_live_worker_lock_is_preserved(self):
        self.assert_live_lock()
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.rc.exists())


class PythonWorker:
    """The activation fixture intercepts every guest command and redirects all files."""
    def setUp(self):
        self.fixture(role.Activation)
        self.root = Path.cwd()
        self.source = self.root/'3proxy'
        self.binary, self.config, self.rc = role.worker.BINARY, role.worker.CONFIG, role.worker.RC
        self.marker = role.worker.install_marker()

    def assert_rejected(self):
        with self.assertRaises(RuntimeError):
            role.worker.snapshot()

    def assert_live_lock(self):
        with role.worker.LOCK.open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                role.worker.main('worker',role.IP,role.PORT)
            self.assertTrue(os.path.samestat(role.worker.LOCK.stat(),os.fstat(lock.fileno())))

    def interrupt_install(self):
        w = role.worker
        Path('confirmed').touch()
        def install(stop):
            publish = w.publish
            def interrupted(source,target,*args):
                publish(source,target,*args)
                if target==w.BINARY:
                    stop()
            with patch.object(w,'publish',interrupted):
                w.activate(role.IP,role.PORT)
        self.interrupt(install)

    def retry(self,rebuilt):
        folder = self.root.parent/'retry'
        folder.mkdir()
        for name in ('channel','confirmed','3proxy.cfg','netvmproxy','pf.conf'):
            (folder/name).write_bytes((self.root/name).read_bytes())
        with chdir(folder):
            Path('3proxy').write_bytes(rebuilt)
            try:
                role.worker.activate(role.IP,role.PORT)
            except RuntimeError as exc:
                self.fail(f'Собственная прерванная установка не возобновляется ({exc})')
            self.assertTrue(Path('committed').exists())
            self.assertFalse(self.marker.exists())


class ShellWorker:
    """Exercise only the production file gate, lock and file publication on dummy files."""
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root/'3proxy'
        self.source.write_bytes(b'first install')
        self.binary = self.root/'usr/sbin/3proxy'
        self.binary.parent.mkdir(parents=True)
        self.config = self.root/'etc/3proxy.cfg'
        self.config.parent.mkdir()
        self.rc = self.root/'rc'
        (self.root/'3proxy.cfg').write_text('config')
        (self.root/'netvmproxy').write_text('# Managed by NetVM.\n')
        self.marker = self.root/'etc/3proxy.cfg.netvm-install'
        text = (netbsd_service.ASSETS/'activate.sh').read_text()
        self.publish = text[text.index('publish() {'):text.index('restore() {')]
        self.lock = text[text.index('acquire() {'):text.index('publish() {')]
        start = text.index('marker="$config.netvm-install"')
        self.gate = text[start:text.index('for file in "$policy"',start)]
        start = next(line for line in text.splitlines() if 'then begin_install;' in line)
        self.first = start+'\n'+next(line for line in text.splitlines() if line.startswith('publish 3proxy '))+'\n'
        self.remaining = '\n'.join(line for line in text.splitlines()
                                   if line.startswith(('publish 3proxy.cfg ','publish netvmproxy ')))
        for fragment in (self.publish,self.gate,self.first,self.lock,self.remaining):
            self.assertNotIn('npfctl',fragment)
            self.assertNotIn('/etc/',fragment)
            self.assertNotIn('/usr/',fragment)

    def invoke(self,script):
        # Adapt BSD tool syntax, mock privileged ownership and skip system-wide sync.
        body = ('set -eu\nrc=./rc\nbinary=./usr/sbin/3proxy\nconfig=./etc/3proxy.cfg\nlock=./lock\n'
                'sync() { :; }\nsha256() { sha256sum "$2" | cut -d " " -f 1; }\n'
                'stat() { printf "0:"; /usr/bin/stat -c "%h:%a" "$3"; }\n'
                'install() { cp "$7" "$8"; }\n'+script)
        return subprocess.run(['/bin/sh','-eu'],input=body,text=True,cwd=self.root,env={'PATH':'/usr/bin:/bin'},
                              capture_output=True,timeout=5).returncode

    def assert_rejected(self):
        self.assertNotEqual(self.invoke(self.gate),0)

    def assert_live_lock(self):
        active = self.root/'lock'/str(os.getpid())
        active.mkdir(parents=True)
        self.assertNotEqual(self.invoke(self.lock),0)
        self.assertTrue(active.is_dir())

    def interrupt_install(self):
        self.assertEqual(self.invoke(self.gate),0)
        rc = self.invoke(self.lock+self.gate+self.publish+self.first+'kill -KILL "$$"\n')
        self.assertEqual(rc,-signal.SIGKILL)

    def retry(self,rebuilt):
        self.source.write_bytes(rebuilt)
        self.assertEqual(self.invoke(self.lock+self.gate+self.publish+self.first+self.remaining),0,
                         'Собственная прерванная установка блокирует следующую активацию')


# Bind adapters to implementations. Multiple nodes can share a driver without
# sharing a fixture, a deployment name or a test result.
WORKERS = {
    parallel_service._openbsd_configure: PythonWorker,
    parallel_service._netbsd_configure: ShellWorker,
}


def register():
    def expose(node,contract,*adapters):
        name = node.role.replace('-', '_')+'_'+contract.__name__
        globals()[name] = type(name,(*adapters,contract,Isolated),{'__module__':__name__})

    for node in gateway_nodes.ADDITIONAL:
        driver = parallel_service.resolve(node).apply
        expose(node,Publication,WORKERS[driver])
        # These checks exercise the actual offline recovery entry point, which
        # only operates on the profile it owns.
        if node == recovery.node.node:
            for contract in (OfflineRecovery,RescueChecks,ImageChecks):
                expose(node,contract)


register()
