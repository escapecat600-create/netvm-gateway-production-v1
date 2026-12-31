"""Use fake sysfs, route tables and libvirt for the development Wi-Fi path."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import setup_wifi as setup
import wait_usb_adapter as waiter


PORT = '5-6:1.0'
ALIAS = 'usb:v1234pABCDd0200dc00dsc00dp00icFFiscFFipFFin00'
BDF = '0000:03:00.1'


class Adapter(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        usb, net = self.root/'usb', self.root/'net'
        self.dev = self.root/'pci0000:00'/BDF
        self.radio = self.dev/'usb5'/'5-6'
        self.link = self.radio/PORT/'net/guest0'
        self.group = self.root/'23/devices'
        for directory in (usb,net,self.group,self.root/'xhci_hcd',self.link/'phy80211',self.root/'build'):
            directory.mkdir(parents=True)
        (self.dev/'driver').symlink_to(self.root/'xhci_hcd')
        (self.dev/'iommu_group').symlink_to(self.group.parent)
        (self.group/BDF).symlink_to(self.dev)
        for key,value in dict(vendor='0x0001', device='0x0002', subsystem_vendor='0x0003',
                              subsystem_device='0x0004', **{'class':'0x0c0330'}).items():
            (self.dev/key).write_text(value)
        (self.link/'device').symlink_to(self.radio/PORT)
        (self.link/'carrier').write_text('0')
        (self.radio/'devnum').write_text('6')
        (self.radio/PORT/'modalias').write_text(ALIAS)
        (net/'guest0').symlink_to(self.link)
        (usb/PORT).symlink_to(self.radio/PORT)
        (usb/'5-6').symlink_to(self.radio)
        self.info = dict(ifname='guest0',operstate='DOWN',flags=['UP','NO-CARRIER'],addr_info=[])
        self.table = {'-4':[{'dst':'default','dev':'primary'}],'-6':[],
                      'observed':{'-4':{'paths':{'example':{'dev':'tunnel'}}}}}
        for module, key, value in ((setup,'ROOT',self.root), (setup.wifi,'USB',usb),
                                   (setup.pci,'PCI',self.dev.parent), (waiter,'NET',net), (waiter,'USB',usb)):
            self.enterContext(patch.object(module,key,value))
        self.routes = self.enterContext(patch.object(setup.lan,'routes',return_value=self.table))
        self.enterContext(patch.object(setup.lan,'run',side_effect=lambda *cmd:json.dumps([self.info])))
        self.enterContext(patch.object(setup,'time'))
        self.run = self.enterContext(patch.object(setup.subprocess,'run'))
        self.check = self.enterContext(patch.object(setup.pci,'check'))
        self.enroll = self.enterContext(patch.object(setup.pci,'enroll'))

    def test_select_by_port_name_or_id_only_when_unique(self):
        for selector in (PORT, 'guest0','1234:abcd'):
            port, alias, entry, _, name = setup.attached(selector,self.table)
            self.assertEqual((port,alias,entry['USB_PCI_BDF'],name),(PORT,ALIAS,BDF,'guest0'))
        (waiter.USB/'1-2:1.0').symlink_to(self.radio/PORT)
        for selector in ('1234:ABCD','guest0','missing'):
            with self.assertRaisesRegex(ValueError,'один'):
                setup.attached(selector,self.table)

    def test_refuse_ip_link_or_master(self):
        for extra in (dict(operstate='UP'),dict(flags=['LOWER_UP']),dict(master='bridge'),
                      dict(addr_info=[{'family':'inet6'}])):
            with patch.dict(self.info,extra),self.assertRaises(ValueError):
                setup.stage(PORT,self.table)
        (self.link/'carrier').write_text('1')
        with self.assertRaises(ValueError):
            setup.stage(PORT,self.table)
        self.run.assert_not_called()

    def test_refuse_ipv4_ipv6_multipath_or_policy_route(self):
        for family in ('-4','-6'):
            for path in ({'dev':'guest0'},{'nexthops':[{'dev':'guest0'}]}):
                with patch.dict(self.table,{family:[*self.table[family],path]}),self.assertRaises(ValueError):
                    setup.attached(PORT,self.table)
        self.table['observed']['-4']['paths']['example']['dev']='guest0'
        with self.assertRaises(ValueError):
            setup.attached(PORT,self.table)

    def test_refuse_shared_controller_or_group(self):
        (self.dev/'usb6'/'6-1').mkdir(parents=True)
        with self.assertRaisesRegex(ValueError,'другие устройства'):
            setup.attached(PORT,self.table)
        (self.dev/'usb6'/'6-1').rmdir()
        (waiter.NET/'primary').symlink_to(self.link)
        with self.assertRaisesRegex(ValueError,'другой сетевой'):
            setup.attached(PORT,self.table)
        (self.group/'other').symlink_to(self.root)
        with self.assertRaisesRegex(ValueError,'IOMMU'):
            setup.attached(PORT,self.table)

    def test_reenumerated_adapter_stops_before_build(self):
        setup.time.sleep.side_effect=lambda seconds:(self.radio/'devnum').write_text('7')
        with self.assertRaisesRegex(ValueError,'переподключился'):
            setup.stage(PORT,self.table)
        self.run.assert_not_called()
        self.enroll.assert_not_called()

    def prepared(self):
        digest = '3'*64
        stage = self.root/'build/sys-net-stages'/digest
        stage.mkdir(parents=True)
        (stage/'adapter.alias').write_text(ALIAS)
        (self.root/'build/sys-net-selected').write_text(digest)
        return digest

    def resume_record(self):
        digest = self.prepared()
        stage = self.root/'build/sys-net-stages'/digest
        (stage/'checksums').write_text('b'*64+'  sys-net.qcow2\n')
        entry = setup.attached(PORT,self.table)[2]
        self.enterContext(patch.object(setup.profiles,'current_entry',return_value=entry))
        self.enterContext(patch.object(setup.topology,'domain'))
        self.guest = self.enterContext(patch.object(setup.lan,'virsh',side_effect=lambda cmd,*args:
            {'dumpxml':'<domain><uuid>123</uuid></domain>','domstate':'shut off'}[cmd]))
        self.remove = self.enterContext(patch.object(waiter,'removed'))
        return dict(config=entry,sha256='b'*64,uuid='123',phase='started')

    def test_resume_rechecks_empty_controller_without_rebuilding(self):
        record = self.resume_record()
        setup.resume_adapter(record,self.table)
        self.remove.assert_called_once_with(PORT,waiter.USB)
        self.check.assert_called_once_with(record['config'])
        self.run.assert_not_called()
        self.enroll.assert_not_called()
        self.remove.reset_mock()
        self.radio.rename(self.root/'gone')
        setup.resume_adapter(record,self.table)
        self.remove.assert_not_called()

    def test_registered_guest_resume_preserves_preflight_and_both_physical_steps(self):
        record = self.resume_record()
        self.guest.side_effect=lambda cmd,*args:{
            'list':'sys-net','domuuid':'123','domstate':'shut off',
            'dumpxml':'<domain><uuid>id</uuid></domain>' if args[0]=='sys-firewall' else '<domain><uuid>123</uuid></domain>'}[cmd]
        seen=[]
        def commands(*args):
            if args[0]=='ip':
                return json.dumps([self.info])
            seen.append(args[-1])
            return {'--resume-info':json.dumps(record),'--phase':'started'}[args[-1]]
        launch=self.enterContext(patch.object(setup,'launch',side_effect=lambda *a:seen.append('launch')))
        setup.lan.run.side_effect=commands
        self.remove.side_effect=lambda *args:seen.append('removed')
        self.check.side_effect=lambda *args:seen.append('empty')
        self.run.side_effect=lambda cmd,**kw:seen.append(Path(cmd[0]).name)
        with patch.object(setup.verify,'main'),patch.object(setup.access,'pinned',return_value=('id',None,'key')), \
             patch.object(setup.endpoint,'deployed',return_value=setup.endpoint.LEGACY), \
             patch.object(setup.profiles,'execute'),patch.object(setup.access,'main') as wifi:
            setup.provision(baseline=self.table)
        self.assertEqual(seen,['--resume-info','removed','empty','preflight.sh','--phase',
                               'backup_state.sh','launch'])
        guests={'sys-net':'123','sys-firewall':'id'}
        self.assertEqual(launch.call_args.args[:2],('shut off',guests))
        wifi.assert_called_once_with(['wifi'],wait_radio=True,options={'wifi':None},expected=guests,
                                     prompt_adapter=True)
        self.enroll.assert_not_called()

    def test_resume_refuses_foreign_guest_profile_stage_radio_or_active_link(self):
        record = self.resume_record()
        for field in (dict(config={}),dict(uuid='foreign'),dict(sha256='a'*64),dict(phase='starting')):
            with self.subTest(field=field),self.assertRaises(ValueError):
                setup.resume_adapter({**record,**field},self.table)
        with patch.dict(self.info,operstate='UP'), self.assertRaisesRegex(ValueError,'Не извлекайте'):
            setup.resume_adapter(record,self.table)
        (self.radio/PORT/'modalias').write_text(ALIAS.replace('ABCD','AAAA'))
        with self.assertRaisesRegex(ValueError,'опознать'):
            setup.resume_adapter(record,self.table)
        self.remove.assert_not_called()
        self.check.assert_not_called()

    def test_resume_detects_autoconnect_before_prompt_and_route_loss_after_removal(self):
        record = self.resume_record()
        setup.time.sleep.side_effect=lambda seconds:self.info.update(operstate='UP')
        with self.assertRaisesRegex(ValueError,'Не извлекайте'):
            setup.resume_adapter(record,self.table)
        self.remove.assert_not_called()
        self.info.update(operstate='DOWN')
        setup.time.sleep.side_effect=None
        self.remove.side_effect=lambda *args:setattr(self.routes,'return_value',{'-4':[],'-6':[],'observed':{}})
        with self.assertRaisesRegex(ValueError,'Путь выхода'):
            setup.resume_adapter(record,self.table)
        self.check.assert_not_called()

    def test_empty_pci_must_pass_before_enrollment_or_registration(self):
        self.prepared()
        self.check.side_effect=ValueError('busy')
        with patch.object(waiter,'removed') as removed,self.assertRaisesRegex(ValueError,'busy'):
            setup.stage(PORT,self.table)
        removed.assert_called_once_with(PORT,waiter.USB)
        self.check.assert_called_once()
        self.enroll.assert_not_called()
        self.assertEqual(self.run.call_count,1)
        self.assertEqual(self.run.call_args.args[0][-1],PORT)

    def test_enroll_only_after_removal_validation_and_preserve_build_identity(self):
        digest = self.prepared()
        seen=[]
        self.check.side_effect=lambda entry:seen.append(('check',entry['USB_PCI_BDF']))
        self.enroll.side_effect=lambda bdf:seen.append(('enroll',bdf))
        with patch.object(waiter,'removed',side_effect=lambda port,root:seen.append(('removed',port))):
            setup.stage('guest0',self.table)
        self.assertEqual(seen,[('removed',PORT),('check',BDF),('enroll',BDF)])
        self.assertEqual(self.run.call_args.kwargs['env']['NETVM_EXPECT_STAGE'],digest)
        self.assertEqual(self.run.call_args.kwargs['env']['NETVM_EXPECT_PCI'].split()[0],BDF)

    def test_autoconnect_during_build_stops_before_prompt_to_remove(self):
        self.prepared()
        self.run.side_effect=lambda *a,**kw:self.info.update(operstate='UP')
        with patch.object(waiter,'removed') as removed,self.assertRaisesRegex(ValueError,'Не извлекайте'):
            setup.stage('guest0',self.table)
        removed.assert_not_called()
        self.enroll.assert_not_called()

    def test_freebsd_pin_first_reject_new_selector_on_existing_guest(self):
        seen=[]
        with patch.object(setup.verify,'main',side_effect=lambda **kw:seen.append('pin')), \
             patch.object(setup.access,'pinned',side_effect=lambda *a:('id',seen.append('read'),'key')), \
             patch.object(setup.endpoint,'deployed',return_value=setup.endpoint.LEGACY), \
             patch.object(setup.lan,'virsh',return_value='sys-net'), \
             self.assertRaisesRegex(ValueError,'без --adapter'):
            setup.provision(adapter=PORT,baseline=self.table)
        self.assertEqual(seen,['pin','read'])
        self.run.assert_not_called()

    def test_guest_changed_after_pin_stops_before_adapter(self):
        with patch.object(setup.verify,'main'),patch.object(setup.access,'pinned',return_value=('other',None,'key')), \
             patch.object(setup.endpoint,'deployed',return_value=setup.endpoint.LEGACY), \
             patch.object(setup.lan,'virsh') as guest, self.assertRaisesRegex(ValueError,'UUID sys-firewall'):
            setup.provision(firewall_uuid='fw',baseline=self.table)
        guest.assert_not_called()
        self.run.assert_not_called()

    def test_registration_mismatch_stops_before_removal_request(self):
        setup.lan.run.side_effect=lambda *cmd:json.dumps({'uuid':'previous'})
        with patch.object(setup.verify,'main'),patch.object(setup.access,'pinned',return_value=('fw',None,'key')), \
             patch.object(setup.endpoint,'deployed',return_value=setup.endpoint.LEGACY), \
             patch.object(setup.lan,'virsh',side_effect=['sys-net','new','shut off']), \
             patch.object(setup,'resume_adapter') as resume,self.assertRaisesRegex(ValueError,'Не извлекайте'):
            setup.provision(firewall_uuid='fw',baseline=self.table)
        resume.assert_not_called()
        self.run.assert_not_called()

    def test_user_route_changes_stop_before_boot_and_after_wifi(self):
        gone = {'-4':[],'-6':[],'observed':{}}
        def query(cmd,*args):
            uuid='id' if args[0]=='sys-firewall' else 'net'
            return {'list':'sys-net','domuuid':'net','domstate':'running','dumpxml':f'<domain><uuid>{uuid}</uuid></domain>'}[cmd]
        for drift in ('before','after'):
            self.routes.return_value = gone if drift=='before' else self.table
            with patch.object(setup.verify,'main'),patch.object(setup.access,'pinned',return_value=('id',None,'key')), \
                 patch.object(setup.endpoint,'deployed',return_value=setup.endpoint.LEGACY), \
                 patch.object(setup.lan,'virsh',side_effect=query),patch.object(setup.profiles,'execute'), \
                 patch.object(setup,'launch') as launch,patch.object(setup.access,'main',side_effect=lambda *a,**kw:setattr(self.routes,'return_value',gone)) as call, \
                 self.assertRaisesRegex(ValueError,'Путь выхода'):
                setup.provision(baseline=self.table)
            self.assertEqual(call.called,drift=='after')
            self.assertEqual(launch.called,drift=='after')

    def test_usb_reset_does_not_count_as_insertion_or_removal(self):
        with patch.object(waiter,'time') as clock:
            now = [0]
            clock.monotonic.side_effect=lambda:now[0]
            clock.sleep.side_effect=lambda n:now.__setitem__(0,now[0]+n)
            row = (PORT,ALIAS,'1234:ABCD',['guest0'],'wifi')
            def rows():
                if 2 <= now[0] < 3:
                    return []
                return [row]
            snapshots = iter([[]])
            with patch.object(waiter,'interfaces',side_effect=lambda:next(snapshots,rows())):
                self.assertEqual(waiter.wait(),PORT)
            self.assertEqual(now[0],6)
            now[0]=0
            def presence():
                if not 1<=now[0]<2:
                    raise FileNotFoundError
            with patch.object(Path,'lstat',side_effect=presence):
                waiter.removed(PORT,waiter.USB)
            self.assertEqual(now[0],5)
