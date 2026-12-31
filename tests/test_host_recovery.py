"""Offline interleavings of host setup and FreeBSD power operations."""
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import backup_freebsd as cold
import service_state as svc
import verify_freebsd as verify


class ServiceLock(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(svc,'BUILD',folder))
        self.enterContext(patch.object(svc,'HOST_LOCK',folder/'host.lock'))
        svc.HOST_LOCK.touch()
        self.enterContext(patch.object(sys.stdin,'isatty',return_value=True))
        self.enterContext(patch.object(os,'geteuid',return_value=1000))
        self.enterContext(patch.dict(os.environ,SSH_CONNECTION=''))

    def test_setup_blocks_service_restore(self):
        with svc.setup_lock(), patch.object(svc,'_restore') as action:
            with self.assertRaisesRegex(ValueError,'выполняется'):
                svc.restore('before-services-test')
            action.assert_not_called()

    def test_restore_keeps_lock_through_postcheck(self):
        unit = 'firewalld.service'
        before = {unit:dict(ActiveState='inactive',UnitFileState='disabled')}
        after = {unit:dict(ActiveState='active',UnitFileState='disabled')}
        folder = svc.BUILD/'before-services-one'
        folder.mkdir()
        (folder/'services.json').write_text(json.dumps(
            dict(boot=svc.BOOT.read_text(),before=before,after=after,requested=[unit])))
        observations = []
        def inspect(units):
            with (svc.BUILD/'setup.lock').open() as other, self.assertRaises(BlockingIOError):
                fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            observations.append(units)
            return before if len(observations)==3 else after
        with patch.object(svc,'inspect',side_effect=inspect), patch('builtins.input',return_value='RESTORE'), \
             patch.object(svc.subprocess,'run') as command,patch.object(svc.subprocess,'check_output',return_value='False'):
            svc.restore(folder.name)
        self.assertEqual(len(observations),3)
        self.assertIn('stop',command.call_args.args[0])
        with svc.setup_lock():
            pass

    def test_failed_service_not_reported_stopped(self):
        unit = 'firewalld.service'
        before = {unit:dict(ActiveState='inactive',UnitFileState='disabled')}
        current = {unit:dict(ActiveState='failed',UnitFileState='disabled')}
        journal = dict(boot=svc.BOOT.read_text(),before=before,after=current,requested=[unit])
        with patch.object(svc,'inspect',return_value=current), self.assertRaisesRegex(ValueError,unit):
            svc.targets(journal)


class FreeBSDPower(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(cold.locations,'IMAGES',root))
        self.enterContext(patch.object(cold,'POWER',root/'power.json'))
        self.enterContext(patch.object(cold.plan,'INFRA',root))
        self.xml='<domain><name>sys-firewall</name><uuid>uuid</uuid></domain>'
        self.uuid='uuid'
        self.files='1:111\n1:222\n1:333'
        self.digest='a'*64
        self.current='running'
        self.interrupt=False
        self.commands=[]
        self.enterContext(patch.object(cold,'state',side_effect=self.state))
        self.enterContext(patch.object(cold,'virsh',side_effect=self.query))
        self.enterContext(patch.object(cold.lan,'virsh',side_effect=self.action))
        self.enterContext(patch.object(cold,'verify_disk'))
        self.chain=self.enterContext(patch.object(cold,'check_disk_chain'))
        self.enterContext(patch.object(cold.plan,'run',side_effect=self.run_fake))

    def state(self,uuid):
        if self.interrupt and self.commands==['shutdown']:
            self.interrupt=False
            raise KeyboardInterrupt
        return self.current

    def run_fake(self,*args):
        return {'stat':self.files,'sha256sum':self.digest}[args[1]]

    def query(self,cmd,*args):
        return {'domuuid':self.uuid,'domid':'1','list':'','dumpxml':self.xml}[cmd]

    def action(self,cmd,uuid,*args):
        self.commands.append(cmd)
        self.assertEqual(uuid,'uuid')
        if cmd=='shutdown':
            self.assertEqual(cold.power_record()['phase'],'stopping')
            self.assertEqual(cold.POWER.stat().st_mode & 0o777,0o600)
            if not self.interrupt:
                self.current='shut off'
        elif cmd=='start':
            self.assertEqual(self.current,'shut off')
            self.current='running'
        else:
            self.fail(cmd)

    def test_interrupt_while_awaiting_acpi_and_resume(self):
        self.interrupt=True
        with self.assertRaises(KeyboardInterrupt), cold.stopped('uuid',self.xml,'key'):
            self.fail('guest still running')
        self.assertEqual(self.commands,['shutdown'])
        self.assertEqual(cold.power_record()['phase'],'stopping')
        self.current='shut off'
        marker=cold.locations.IMAGES/'.netvm-exchange.pending'
        marker.touch()
        with self.assertRaisesRegex(ValueError,'замена дисков'):
            cold.resume('uuid')
        self.assertEqual(self.commands,['shutdown'])
        marker.unlink()
        self.assertTrue(cold.resume('uuid'))
        self.assertEqual(self.commands,['shutdown','start'])
        self.assertEqual(self.chain.call_args_list,[call(running=True),call(verify_images=True)])
        self.assertIsNone(cold.power_record())
        self.assertFalse(cold.resume('uuid'))

    def test_expired_acpi_without_shutdown_preserves_intent(self):
        self.interrupt=True
        with patch.object(cold,'ACPI_TIMEOUT',0):
            with self.assertRaises(KeyboardInterrupt), cold.stopped('uuid',self.xml,'key'):
                self.fail('guest still running')
            with self.assertRaisesRegex(ValueError,'ACPI'):
                cold.resume('uuid')
        self.assertEqual(self.commands,['shutdown'])
        self.assertEqual(cold.power_record()['phase'],'stopping')

    def test_bad_chain_before_acpi_keeps_vm_running(self):
        self.chain.side_effect=ValueError('bad disk')
        with self.assertRaisesRegex(ValueError,'bad disk'), cold.stopped('uuid',self.xml,'key'):
            self.fail('unexpected ACPI request')
        self.assertEqual(self.commands,[])
        self.assertIsNone(cold.power_record())

    def test_interrupt_in_backup_always_returns_matching_vm(self):
        with self.assertRaises(KeyboardInterrupt), cold.stopped('uuid',self.xml,'backup'):
            self.assertEqual(cold.power_record()['phase'],'stopped')
            raise KeyboardInterrupt
        self.assertIsNone(cold.power_record())
        self.assertEqual(self.commands,['shutdown','start'])

    def test_never_resume_changed_identity(self):
        for attr,value in [('uuid','other'),('xml',self.xml+' '),('files','1:444\n1:222\n1:333'),('digest','b'*64)]:
            with self.subTest(field=attr):
                self.commands=[]
                self.current='running'
                with patch.object(self,attr,getattr(self,attr)):
                    with self.assertRaises(ValueError), cold.stopped('uuid',self.xml,'backup'):
                        setattr(self,attr,value)
                    self.assertEqual(self.commands,['shutdown'])
                    self.assertEqual(cold.power_record()['phase'],'stopped')
                cold.resume('uuid')

    def test_apply_phase_is_irreversible(self):
        with cold.stopped('uuid',self.xml,'replace'):
            pass
        self.assertEqual(cold.power_record()['phase'],'applying')
        with self.assertRaises(ValueError):
            cold.resume('uuid')
        with self.assertRaises(ValueError):
            cold.finish_replacement('uuid')
        self.assertEqual(self.commands,['shutdown'])
        self.uuid='new'
        cold.finish_replacement('uuid')
        self.assertIsNone(cold.power_record())

    def test_incomplete_stopping_journal_is_preserved(self):
        cold._save(dict(phase='stopping',operation='key',identity=cold._identity('uuid')))
        self.current='shut off'
        with self.assertRaisesRegex(ValueError,'журнал'):
            cold.resume('uuid')
        self.assertTrue(cold.POWER.exists())
        self.assertEqual(self.commands,[])

    def test_verify_waits_for_guest_after_resume(self):
        self.current='shut off'
        self.enterContext(patch.object(verify.endpoint,'deployed',return_value=verify.endpoint.LEGACY))
        cold._save(dict(phase='stopped',operation='key',identity=cold._identity('uuid')))
        with patch.dict(os.environ,SSH_CONNECTION=''), patch.object(sys.stdin,'isatty',return_value=True), \
             patch.object(verify,'virsh',return_value='uuid'),patch.object(verify.deploy,'postcheck'), \
             patch.object(verify.lan,'routes',return_value={}),patch.object(verify.lan,'paths',return_value={}), \
             patch.object(verify.plan,'run',side_effect=lambda *a: '' if a[1]=='python3' else self.run_fake(*a)), \
             patch('replace_freebsd.wait_guest',side_effect=ValueError('wait')) as wait:
            with self.assertRaisesRegex(ValueError,'wait'):
                verify.main()
            wait.assert_called_once()
        self.assertEqual(self.commands,['start'])
