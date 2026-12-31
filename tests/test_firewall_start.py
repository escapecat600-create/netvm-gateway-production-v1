"""Exercise both off and running sys-firewall using only an in-memory libvirt stub."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import firewall_start as start
import first_setup as first
import verify_freebsd as verify
import prepare_openbsd

UUID='a0d33113-d548-465a-97ec-d80c753bdcb6'
XML=f"""<domain type="kvm"><name>sys-firewall</name><uuid>{UUID}</uuid><os><boot dev="hd"/></os>
<devices>
<disk type="file" device="disk"><source file="{start.cold.DISK}"/><driver type="qcow2"/></disk>
<disk type="file" device="cdrom"><source file="{start.cold.SEED}"/><driver type="raw"/><readonly/></disk>
<interface type="network"><model type="virtio"/><source network="netvm-isolated"/></interface>
<interface type="network"><model type="virtio"/><source network="netvm-wan"/></interface>
</devices></domain>"""


class Start(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/'build').mkdir()
        self.xml=XML
        self.autostart='disable'
        self.running=False
        self.blocked=set()
        self.mutations=[]
        self.field='Managed save: no\nAutostart Once: disable'
        def fake(module,name,*args,**kwargs):
            return self.enterContext(patch.object(module,name,*args,**kwargs))
        fake(start.locations,'IMAGES',self.root)
        fake(start.lan,'ROOT',self.root)
        fake(start.cold,'STATE',self.root/'terraform.tfstate')
        self.record=fake(start.cold,'power_record',return_value=None)
        fake(start.lan,'virsh',side_effect=self.virsh)
        fake(start.lan,'run',side_effect=self.info)
        fake(start.cold,'state',side_effect=lambda u:'running' if self.running else 'shut off')
        fake(start.lan,'routes',return_value={})
        self.stable=fake(start.lan,'unchanged',return_value=True)
        self.invoke=fake(start.subprocess,'run')
        self.disk=fake(start.cold,'check_disk_chain')
        self.members=fake(start.topology,'check_members')
        self.address=fake(start.infra,'check_free_address')
        self.endpoint=fake(start.endpoint,'deployed',return_value=start.endpoint.LEGACY)

    def info(self,*args):
        self.assertEqual(args[-2:],('dominfo',UUID))
        return (f'Id: {"23" if self.running else "-"}\nName: sys-firewall\nUUID: {UUID}\n'
                f'State: {"running" if self.running else "shut off"}\nPersistent: yes\n'
                f'Autostart: {self.autostart}\n{self.field}')

    def virsh(self,cmd,*args):
        if cmd=='list':
            return 'sys-firewall' if self.blocked.intersection(args) else ''
        if cmd=='domuuid':
            return UUID
        if cmd=='dumpxml':
            self.assertEqual(args,(UUID,'--inactive'))
            return self.xml
        self.mutations.append((cmd,*args))
        if cmd=='start':
            self.running=True
        elif cmd=='autostart':
            self.autostart='disable'
        else:
            self.fail(cmd)

    def test_exchange_blocks_both_guests_before_disk_or_pci(self):
        marker = self.root/'.netvm-exchange.pending'
        marker.touch()
        with self.assertRaisesRegex(ValueError,'замена дисков'):
            first.setup(start_only=True)
        with self.assertRaisesRegex(ValueError,'замена дисков'):
            start.ensure_running(UUID,{})
        with patch.object(start.topology,'virsh') as virsh, self.assertRaisesRegex(ValueError,'замена дисков'):
            start.topology.start_alpine({}, {}, UUID)
        virsh.assert_not_called()
        self.disk.assert_not_called()
        self.invoke.assert_not_called()
        self.assertEqual(self.mutations,[])
        marker.unlink()
        start.locations.require_no_exchange()
        marker.symlink_to(self.root/'absent')
        with self.assertRaisesRegex(ValueError,'замена дисков'):
            start.locations.require_no_exchange()
        with patch.object(Path,'lstat',side_effect=PermissionError), self.assertRaisesRegex(ValueError,'проверить'):
            start.locations.require_no_exchange()

    def test_existing_off_guest_starts_once_by_uuid(self):
        self.assertTrue(start.ensure_running(UUID,{}))
        self.assertFalse(start.ensure_running(UUID,{}))
        self.assertEqual(self.mutations,[('start',UUID)])
        self.disk.assert_called_once_with()
        self.members.assert_called_once_with([])
        self.address.assert_called_once_with(start.endpoint.LEGACY)
        self.assertEqual(self.invoke.call_args_list,[
            call(['sudo','qemu-img','check','-q','-f','qcow2',start.cold.DISK],check=True,timeout=90),
            call(['sudo','qemu-img','check','-q','-f','qcow2',start.cold.plan.BASE],check=True,timeout=90),
            call([str(self.root/'scripts/backup_state.sh')],check=True)])
        folder,=(self.root/'build').iterdir()
        self.assertEqual(folder.stat().st_mode & 0o777,0o700)
        self.assertEqual((folder/'sys-firewall.xml').read_text(),XML)
        self.assertEqual(json.loads((folder/'policy.json').read_text())['State'],'shut off')

    def test_openbsd_requires_no_seed_and_a_verified_personal_base(self):
        os_profile = start.firewall_os
        (self.root/'infra').mkdir()
        self.enterContext(patch.object(os_profile,'ROOT',self.root))
        self.enterContext(patch.object(start.cold.plan,'ROOT',self.root))
        os_profile.choose('openbsd',self.root,save=True)
        with self.assertRaisesRegex(ValueError,'состав дисков'):
            start.ensure_running(UUID,{})
        self.xml = '\n'.join(line for line in XML.splitlines() if 'device="cdrom"' not in line)
        admin = self.root/'admin.pub'
        admin.write_text('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'A'*43)
        self.enterContext(patch.object(prepare_openbsd.admin_key,'public_key',return_value=admin))
        with self.assertRaises(FileNotFoundError):
            start.ensure_running(UUID,{})
        os_profile.write_json(self.root/os_profile.RECEIPT,dict(
            version='8.0',lan_ip=start.endpoint.LEGACY.ip,admin=admin.read_text(),
            host_key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'B'*43,base_sha256='1'*64))
        with patch.object(prepare_openbsd,'verify_base',side_effect=ValueError('bad base')), \
                self.assertRaisesRegex(ValueError,'bad base'):
            start.ensure_running(UUID,{})
        self.assertEqual(self.mutations,[])
        with patch.object(prepare_openbsd,'verify_base') as verify_base:
            self.assertTrue(start.ensure_running(UUID,{}))
            self.assertFalse(start.ensure_running(UUID,{}))
            verify_base.assert_called_once_with('1'*64)
        self.assertEqual(self.mutations,[('start',UUID)])
        self.assertIn(str(os_profile.SYSTEMS['openbsd'].base),self.invoke.call_args_list[-2].args[0])

    def test_unexpected_boot_source_or_uuid(self):
        for old,new in ((UUID,'unrelated'),('device="cdrom"','device="disk"'),('<readonly/>',''),
                        ('<os>','<os><kernel/>'),('netvm-isolated','default'),
                        ('<os>','<os><boot dev="cdrom"/>'),('<os>','<os firmware="efi">'),
                        ('<os>','<bootloader>/other</bootloader><os>'),
                        ('<driver type="qcow2"/>','<driver type="qcow2"/><readonly/>'),
                        ('<driver type="qcow2"/>','<driver type="qcow2"/><shareable/>'),
                        ('<driver type="raw"/>','<driver type="qcow2"/>'),
                        ('<readonly/>','<readonly/><boot order="1"/>'),
                        ('<readonly/>','<readonly/><source file="other.iso"/>'),
                        ('<devices>','<devices><hostdev/>'),(start.cold.SEED,'other.iso')):
            self.xml=XML.replace(old,new)
            with self.subTest(old=old,new=new),self.assertRaises(ValueError):
                start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)
        self.invoke.assert_not_called()

    def test_libvirt_volume_and_read_only_seed(self):
        self.xml=XML.replace(f'type="file" device="disk"><source file="{start.cold.DISK}"',
                             'type="volume" device="disk"><source pool="default" volume="sys-firewall.qcow2"')
        with patch.object(verify.disk,'virsh',return_value=start.cold.DISK) as lookup:
            self.assertEqual(start.snapshot(UUID),self.xml)
            lookup.assert_called_once_with('vol-path','--pool','default','sys-firewall.qcow2')

    def test_failed_or_timed_out_qcow2_check_blocks_start(self):
        for side_effect in ([subprocess.CalledProcessError(2,'qemu-img')],
                            [None,subprocess.TimeoutExpired('qemu-img',90)]):
            self.invoke.reset_mock()
            self.invoke.side_effect=side_effect
            with self.subTest(side_effect=side_effect),self.assertRaises(type(side_effect[-1])):
                start.ensure_running(UUID,{})
            self.assertEqual(self.invoke.call_count,len(side_effect))
            self.assertFalse(self.mutations)
            self.assertFalse(list((self.root/'build').iterdir()))

    def test_only_overlay_leaks_trigger_helper_and_second_check(self):
        self.invoke.side_effect=[subprocess.CalledProcessError(3,'check'),None,None,None]
        self.assertTrue(start.ensure_running(UUID,{}))
        checks=self.invoke.call_args_list
        self.assertEqual(checks[1].args[0][-1],start.cold.plan.BASE)
        self.assertEqual(Path(checks[2].args[0][0]).name,'backup_state.sh')
        self.assertEqual(checks[3].args[0],['sudo','python3','-I','-B',str(self.root/'scripts/qcow_recovery.py'),
                                            UUID,start.hashlib.sha256(XML.encode()).hexdigest()])
        self.assertEqual(self.disk.call_args_list,[call(),call(verify_images=True)])
        self.assertEqual(self.mutations,[('start',UUID)])

    def test_never_repair_base_or_start_after_recovery_error(self):
        leak=subprocess.CalledProcessError(3,'check')
        for failures in ([None,leak],[leak,leak],[leak,None,None,subprocess.CalledProcessError(1,'repair')]):
            self.invoke.reset_mock()
            self.invoke.side_effect=failures
            with self.subTest(failures=failures), self.assertRaises(subprocess.CalledProcessError):
                start.ensure_running(UUID,{})
            self.assertEqual(self.invoke.call_count,len(failures))
            self.assertFalse(self.mutations)

    def test_changed_domain_while_repairing_blocks_start(self):
        def simulate(cmd,**kwargs):
            if cmd[-1]==start.cold.DISK:
                raise subprocess.CalledProcessError(3,cmd)
            if 'python3' in cmd:
                self.xml=XML+' '
        self.invoke.side_effect=simulate
        with self.assertRaisesRegex(ValueError,'XML'):
            start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_snapshots_and_checkpoints_refused(self):
        for flag in ('--with-snapshot','--with-checkpoint'):
            self.blocked={flag}
            with self.assertRaisesRegex(ValueError,'снимки'):
                start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_unsafe_power_policy(self):
        self.autostart='enable'
        with self.assertRaisesRegex(ValueError,'disable-freebsd-autostart'):
            start.ensure_running(UUID,{})
        self.autostart='disable'
        for self.field in ('Managed save: yes','Managed save: no\nAutostart Once: enable',''):
            with self.assertRaisesRegex(ValueError,'dominfo'):
                start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_drift_during_backup(self):
        for action in (lambda:setattr(self,'xml',XML+' '), lambda:setattr(self,'autostart','enable'),
                       lambda:self.root.joinpath('.terraform.tfstate.lock.info').touch()):
            self.xml=XML
            self.autostart='disable'
            self.invoke.side_effect=lambda cmd,**kw: action() if cmd[0].endswith('backup_state.sh') else None
            with self.assertRaisesRegex(ValueError,'блокировки'):
                start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_changed_route_or_endpoint(self):
        self.stable.return_value=False
        with self.assertRaisesRegex(ValueError,'маршруты'):
            start.ensure_running(UUID,{})
        self.stable.return_value=True
        self.endpoint.side_effect=[start.endpoint.LEGACY,None]
        with self.assertRaisesRegex(ValueError,'маршруты'):
            start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_foreign_bridge_member_blocks_start(self):
        self.members.side_effect=ValueError('unknown tap')
        with self.assertRaisesRegex(ValueError,'unknown tap'):
            start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_running_alpine_must_match_registration(self):
        xml='<domain><uuid>alpine</uuid></domain>'
        record={'phase':'started','config':{'USB_PCI_BDF':'bdf'},'uuid':'alpine'}
        with patch.object(start.lan,'virsh',side_effect=['sys-net',xml,'sys-net',xml]), \
             patch.object(start.lan,'run',side_effect=[json.dumps(record),json.dumps(dict(record,uuid='other'))]), \
             patch.object(start.topology,'domain') as validate:
            start.check_bridges()
            validate.assert_called_once_with(xml,'sys-net','bdf')
            self.members.assert_called_once_with([xml])
            with self.assertRaisesRegex(ValueError,'регистрация'):
                start.check_bridges()

    def test_interrupted_backup_or_unverified_image(self):
        self.disk.side_effect=ValueError('bad chain')
        with self.assertRaisesRegex(ValueError,'bad chain'):
            start.ensure_running(UUID,{})
        self.invoke.assert_not_called()
        self.disk.side_effect=None
        self.invoke.side_effect=[None,None,OSError('full')]
        with self.assertRaisesRegex(OSError,'full'):
            start.ensure_running(UUID,{})
        self.assertFalse(self.mutations)

    def test_migration_only_changes_flag(self):
        self.running=True
        self.autostart='enable'
        start.disable_autostart(UUID)
        start.disable_autostart(UUID)
        self.assertTrue(self.running)
        self.assertEqual(self.mutations,[('autostart',UUID,'--disable')])
        self.assertEqual(self.autostart,'disable')
        self.invoke.assert_not_called()

    def test_does_not_report_success_if_still_in_autostart_list(self):
        self.blocked={'--autostart'}
        self.autostart='enable'
        with self.assertRaisesRegex(ValueError,'libvirt'):
            start.disable_autostart(UUID)
        self.assertFalse(self.running)

    def test_migration_never_activates_stopped_libvirt(self):
        start.cold.STATE.touch()
        with patch.object(first,'STATE',start.cold.STATE),patch.object(first.plan,'INFRA',self.root), \
             patch.object(sys.stdin,'isatty',return_value=True),patch.dict(os.environ,SSH_CONNECTION=''), \
             patch.object(os,'geteuid',return_value=1000),patch.object(first,'run'), \
             patch.object(first,'active',return_value=False),patch.object(first,'existing') as existing, \
             self.assertRaisesRegex(ValueError,'libvirt'):
            first.migrate_autostart()
        existing.assert_not_called()

    def test_only_intentional_verified_launch_can_start_guest(self):
        with patch.dict(os.environ,SSH_CONNECTION=''),patch.object(verify.plan,'run'), \
             patch.object(verify.lan,'paths'),patch.object(verify.deploy,'postcheck'), \
             patch.object(verify,'virsh',return_value=UUID), \
             patch.object(verify.guest,'guest',side_effect=ValueError('guest off')), \
             patch('replace_freebsd.wait_guest',side_effect=ValueError('guest booting')) as wait:
            with self.assertRaisesRegex(ValueError,'guest off'):
                verify.main()
            with self.assertRaisesRegex(ValueError,'UUID'):
                verify.main(expected_uuid='other')
            self.assertFalse(self.mutations)
            with self.assertRaisesRegex(ValueError,'guest booting'):
                verify.main(expected_uuid=UUID)
            self.assertEqual(self.mutations,[('start',UUID)])
            wait.assert_called_once()
