"""Simulate PCI handoff failures and the Alpine radio waiter without host changes."""
import json
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import pci_audit as pci
import prepare_lan as lan
import register_sys_net as reg
import setup_wifi as wifi
import sys_net_disk as disk
import topology

BDF = '0000:03:00.2'
UUID = '12345678-1234-1234-1234-123456789abc'
CONFIG = {'USB_PCI_BDF':BDF}
GUESTS = {'sys-firewall':'fw','sys-net':UUID}
PATHS = {'observed':{}, '-4':[{'dev':'wifi','dst':'default'}], '-6':[]}
OFFLINE = {'observed':{}, '-4':[], '-6':[]}


class ConfirmController(unittest.TestCase):
    def test_short_consent_with_address_for_information_only(self):
        for answer in ('д','Да','Y',' yes '):
            with self.subTest(answer=answer),patch('builtins.input',return_value=answer) as read, \
                 patch('builtins.print') as output:
                pci.confirm_controller(BDF,'profile')
                self.assertIn(BDF,output.call_args.args[0])
                self.assertNotIn(BDF,read.call_args.args[0])
                self.assertEqual(read.call_count,1)

    def test_cancel_or_address_stops_immediately(self):
        for answer in ('', ' ', 'Н', 'нет', 'n', 'no', BDF, '0000:03:00.1'):
            with patch('builtins.input',side_effect=[answer,'y']) as read, self.assertRaises(ValueError):
                pci.confirm_controller(BDF,'handoff')
            self.assertEqual(read.call_count,1)

    def test_bounded_retries(self):
        with patch('builtins.input',return_value='BDF') as read, self.assertRaises(ValueError):
            pci.confirm_controller(BDF,'profile')
        self.assertEqual(read.call_count,3)

    def test_invalid_address_blocked_even_on_yes(self):
        with patch('builtins.input',return_value='y') as read, self.assertRaises(ValueError):
            pci.confirm_controller('invalid','profile')
        read.assert_not_called()


class Handoff(unittest.TestCase):
    def setUp(self):
        self.started = []
        self.guard = self.enterContext(patch.object(topology.pci_sleep,'ensure'))
        self.protection = self.enterContext(patch.object(topology.pci_sleep,'verify'))
        self.timeout = False
        self.net = reg.xml_for(BDF,UUID)
        self.fw = """<domain><name>sys-firewall</name><uuid>fw</uuid><devices>
          <interface type="network"><source network="netvm-isolated"/><model type="virtio"/></interface>
          <interface type="network"><source network="netvm-wan"/><model type="virtio"/></interface>
          </devices></domain>"""
        for name in ('check','check_autostart','live_members'):
            self.enterContext(patch.object(topology,name))
        self.enterContext(patch.object(topology,'virsh',side_effect=self.virsh))
        self.enterContext(patch('builtins.input',return_value='д'))
        self.record = dict(phase='started',uuid=UUID,file=[1,1],
                           wifi_helper_sha256=disk.digest(ROOT/'scripts/netvm_wifi.py'))
        self.enterContext(patch.object(disk,'verified',return_value=self.record))
        self.enterContext(patch.object(disk,'identity',return_value=[1,1]))
        self.routes = self.enterContext(patch.object(lan,'routes',return_value=PATHS))
        self.online = self.enterContext(patch.object(topology,'check_connectivity'))

    def virsh(self,cmd,*args):
        if cmd=='list':
            return ''
        if cmd=='net-list':
            return 'netvm-isolated\nnetvm-wan'
        if cmd=='net-dumpxml':
            return ((ROOT/'scripts/isolated.xml').read_text() if args[0]==topology.LAN else
                    "<network><name>netvm-wan</name><bridge name='virbr-netwan'/></network>")
        if cmd=='domstate':
            return 'running' if args[0]=='sys-firewall' or self.started else 'shut off'
        if cmd=='dumpxml':
            return self.fw if args[0]=='sys-firewall' else self.net
        self.assertEqual((cmd,args),('start',(UUID,)))
        self.started.append(UUID)
        if self.timeout:
            raise subprocess.TimeoutExpired('start',45)

    def test_old_wifi_requires_offline_upgrade_before_pci(self):
        self.record[disk.WIFI_SHA] = 'a'*64
        with self.assertRaisesRegex(ValueError,'--update-wifi'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertEqual(self.started,[])
        self.guard.assert_not_called()

    def test_firewall_off_stops_before_pci_and_never_implicitly_starts(self):
        def off(cmd,*args):
            return 'shut off' if cmd=='domstate' else self.virsh(cmd,*args)
        with patch.object(topology,'virsh',side_effect=off),self.assertRaisesRegex(ValueError,'--start'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertFalse(self.started)
        self.online.assert_not_called()
        self.guard.assert_not_called()

    def test_inhibitor_failure_prevents_pci_handoff(self):
        self.guard.side_effect = ValueError('logind')
        with self.assertRaisesRegex(ValueError,'logind'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.guard.assert_called_once_with(UUID,BDF)
        self.assertEqual(self.started,[])

    def test_loss_before_transfer_or_at_final_check(self):
        for responses, expected in (([ValueError('lost')],[]), ([None,ValueError('lost')],[UUID])):
            self.protection.side_effect = responses
            with self.assertRaisesRegex(ValueError,'lost'):
                topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
            self.assertEqual(self.started,expected)
            self.protection.assert_called_with(UUID,BDF)

    def test_status_checks_protection_without_mutation(self):
        self.started.append(UUID)
        self.protection.side_effect = ValueError('lost')
        with self.assertRaisesRegex(ValueError,'lost'):
            topology.verify(CONFIG)
        self.guard.assert_not_called()
        self.assertEqual(self.started,[UUID])

    def test_enter_cancels_before_vm_start(self):
        with patch('builtins.input',return_value=''),self.assertRaisesRegex(ValueError,'отменена'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertFalse(self.started)

    def test_power_drift_after_preparation_never_starts_or_prompts(self):
        with patch.object(topology,'confirm_controller') as confirm,patch.object(topology,'reconcile_running') as reconcile:
            with self.assertRaisesRegex(ValueError,'состояние sys-net'):
                topology.verify(CONFIG,initial_state='running',expected=GUESTS)
            self.assertFalse(self.started)
            self.started.append(UUID)
            with self.assertRaisesRegex(ValueError,'состояние sys-net'):
                topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
            confirm.assert_not_called()
            reconcile.assert_not_called()
            self.assertEqual(self.started,[UUID])

    def test_both_uuids_required_before_handoff(self):
        with patch.object(topology,'confirm_controller') as confirm:
            for name in GUESTS:
                guests={**GUESTS,name:'changed'}
                with self.subTest(name=name),self.assertRaisesRegex(ValueError,'UUID '+name):
                    topology.verify(CONFIG,initial_state='shut off',expected=guests)
            with self.assertRaisesRegex(ValueError,'UUID'):
                topology.verify(CONFIG,initial_state='shut off')
            confirm.assert_not_called()
        self.assertFalse(self.started)

    def test_changed_alpine_just_before_confirmation(self):
        def exchange(*args,**kwargs):
            self.net = self.net.replace(UUID,'other')
        with patch.object(topology,'check',side_effect=exchange),patch.object(topology,'confirm_controller') as confirm, \
             self.assertRaisesRegex(ValueError,'UUID'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        confirm.assert_not_called()
        self.assertFalse(self.started)

    def test_new_domain_after_start_never_receives_wifi_or_configuration(self):
        for action in ('wifi','configure'):
            with patch.object(wifi.endpoint,'deployed',return_value=wifi.endpoint.LEGACY), \
                 patch.object(wifi.access,'pinned',side_effect=[('other',None,'key'),(UUID,None,'key')]), \
                 patch.object(wifi.access,'configure') as config,patch.object(subprocess,'run') as command, \
                 self.assertRaisesRegex(ValueError,'UUID'):
                wifi.access.main([action],expected=GUESTS)
            config.assert_not_called()
            command.assert_not_called()

    def test_loss_on_start(self):
        self.routes.side_effect=lambda: OFFLINE if self.started else PATHS
        with self.assertRaisesRegex(ValueError,'после передачи PCI'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertEqual(self.started,[UUID])
        self.assertEqual(self.online.call_count,1)

    def test_lost_during_https(self):
        self.routes.side_effect=[PATHS,PATHS,PATHS,OFFLINE]
        with self.assertRaisesRegex(ValueError,'при проверке HTTPS'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertEqual(self.online.call_count,2)

    def test_failed_probe_before_or_after(self):
        self.online.side_effect=[RuntimeError('offline'),None,RuntimeError('offline')]
        with self.assertRaises(RuntimeError):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertFalse(self.started)
        with self.assertRaisesRegex(ValueError,'DNS/HTTPS'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertEqual(self.started,[UUID])

    def test_uncertain_start_checks_paths_and_never_resets(self):
        self.timeout=True
        with self.assertRaisesRegex(ValueError,'Исход запуска'):
            topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.assertEqual(self.online.call_count,2)
        self.assertEqual(self.started,[UUID])

    def test_no_direct_probe_in_blind_host(self):
        topology.verify(CONFIG,initial_state='shut off',expected=GUESTS)
        self.online.reset_mock()
        topology.verify(CONFIG)
        self.online.assert_not_called()
        self.assertEqual(self.started,[UUID])

    def test_running_guest_that_stops_is_not_restarted(self):
        self.started.append(UUID)
        def unexpected_shutdown(*,complete=False,expected=None):
            if not complete:
                # The guest disappears after reconcile_running confirmed its state.
                self.started.clear()
            return {}
        with patch.object(topology,'reconcile_running'), \
             patch.object(topology,'live_members',side_effect=unexpected_shutdown), \
             self.assertRaisesRegex(ValueError,'состояние ВМ изменилось'):
            topology.verify(CONFIG,initial_state='running',expected=GUESTS)
        self.assertFalse(self.started)
        self.online.assert_not_called()

    def test_user_route_drift_stops_before_prompt(self):
        self.check_wifi_preflight(drift=False)

    def test_listener_drift_stops_before_pci(self):
        self.check_wifi_preflight(drift=True)

    def check_wifi_preflight(self,drift):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root/'build').mkdir()
        self.routes.side_effect=[PATHS,OFFLINE]
        ep=wifi.endpoint.Endpoint('10.137.0.26',54281)
        next_ep=ep._replace(port=15201) if drift else ep
        self.enterContext(patch.object(wifi.endpoint,'deployed',side_effect=[ep,next_ep]))
        def query(cmd,*args):
            return {'list':'sys-net','domuuid':UUID,'domstate':'shut off',
                    'dumpxml':self.fw if args[0]=='sys-firewall' else self.net}[cmd]
        with patch.object(wifi,'ROOT',root),patch.object(wifi.access,'pinned',return_value=('fw',None,'known')) as pin, \
             patch.object(wifi.access,'main') as panel,patch.object(wifi.verify,'main'), \
             patch.object(lan,'virsh',side_effect=query),patch.object(lan,'run',return_value='started'), \
             patch.object(wifi.profiles,'execute'),patch.object(subprocess,'run'),patch.object(wifi,'launch') as launch:
            with self.assertRaisesRegex(ValueError,'порт sys-firewall' if drift else 'пользователя'):
                wifi.provision()
            pin.assert_called_once_with('sys-firewall',ep.ip)
            self.assertEqual(launch.called,not drift)
            panel.assert_not_called()
        saved,=(root/'build').glob('before-pci-*/routes.json')
        self.assertEqual(json.loads(saved.read_text()),PATHS)


class LaunchGuards(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lock=self.root/'lock'
        self.lock.touch()
        self.enterContext(patch.object(wifi.profiles,'STORE',self.root))
        self.enterContext(patch.object(wifi.profiles,'machine',return_value='machine'))
        self.enterContext(patch.object(sys.stdin,'isatty',return_value=True))
        self.enterContext(patch.dict(os.environ,SSH_CONNECTION=''))
        self.dev=self.enterContext(patch.object(wifi,'development'))
        self.cmd=self.enterContext(patch.object(subprocess,'run'))
        self.entry=dict(zip(wifi.profiles.FIELDS,[BDF,'1234:abcd','2','pci0000:00/01.0/1234:abcd']))
        self.saved={'machine':'machine','profiles':{'test':self.entry},'active':'test','version':1}
        (self.root/'machine.json').write_text(json.dumps(self.saved))
        wifi.profiles.execute('backup',file=self.root/'profiles.json')

    def test_local_development_and_locked_profile_before_topology(self):
        def check_lock(*args,**kwargs):
            with self.lock.open('rb') as lock,self.assertRaises(BlockingIOError):
                fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.cmd.side_effect=check_lock
        wifi.launch('shut off',GUESTS,self.root)
        self.dev.assert_called_once_with()
        self.cmd.assert_called_once_with(['sudo','python3','-B',str(wifi.SCRIPTS/'topology.py'),
                                         'shut off','fw',UUID,*self.entry.values()],check=True)

    def test_refuse_remote_or_locked_or_changed_profile(self):
        with patch.dict(os.environ,SSH_CONNECTION='remote'),self.assertRaisesRegex(ValueError,'локальная'):
            wifi.launch('shut off',GUESTS,self.root)
        with self.lock.open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError,'обновляются'):
                wifi.launch('shut off',GUESTS,self.root)
        self.entry['USB_IOMMU_GROUP']='9'
        (self.root/'machine.json').write_text(json.dumps(self.saved))
        with self.assertRaisesRegex(ValueError,'Профиль PCI'):
            wifi.launch('shut off',GUESTS,self.root)
        self.cmd.assert_not_called()


class Identity(unittest.TestCase):
    def test_order_and_bus_peers(self):
        bridge=Path(self.enterContext(tempfile.TemporaryDirectory()))/'0000:00:02.0'
        target=bridge/BDF
        target.mkdir(parents=True)
        (bridge/'class').write_text('0x060400')
        methods=target/'reset_method'
        for invalid in ('','bus flr','unknown pm','pm unknown'):
            methods.write_text(invalid)
            with self.assertRaises(ValueError):
                pci.check_reset(target)
        methods.write_text('pm bus')
        pci.check_reset(target)
        (bridge/'0000:03:00.3').mkdir()
        with self.assertRaisesRegex(ValueError,'Bus reset'):
            pci.check_reset(target)
        methods.write_text('flr pm')
        pci.check_reset(target)

    def test_volume_number_change_never_adopted(self):
        record=dict(phase='started',config=CONFIG,uuid=UUID,file=[1,5])
        with patch.object(disk,'read',return_value=record),patch.object(disk,'identity',return_value=[2,5]), \
             patch.object(disk,'inspect') as inspect,patch.object(disk,'save') as save:
            with self.assertRaisesRegex(ValueError,'PCI_RECOVERY'):
                disk.verified(UUID,CONFIG)
            inspect.assert_not_called()
            save.assert_not_called()


class Radio(unittest.TestCase):
    alias='usb:v1234p5678d0100dc00dsc00dp00icFFiscFFipFFin00'
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        device=self.root/'sys/bus/usb/devices/4-1:1.0'
        module=self.root/'sys/module/test_wifi'
        interface=self.root/'sys/class/net/wlan0'
        for p in (device/'driver',module,interface/'phy80211',self.root/'dev',self.root/'run',self.root/'etc'):
            p.mkdir(parents=True)
        (device/'modalias').write_text(self.alias)
        (device/'driver/module').symlink_to(module)
        (interface/'device').symlink_to(device)
        self.manifest=self.root/'etc/netvm-adapter'
        self.lab=self.root/'etc/netvm-isolated-radio-test'
        self.good=f'{self.alias}\ntest_wifi\n6-test-lts\n\n'
        src=(ROOT/'scripts/alpine_wlan_setup.sh').read_text().split("<<'WAITER'\n",1)[1].split('\nWAITER\n',1)[0]
        for prefix in ('/sys/','/etc/','/run/','/dev/'):
            src=src.replace(prefix,str(self.root)+prefix)
        self.script=(src.replace('exec /sbin/wpa_supplicant ', 'exec /bin/echo supplicant_called ')
                     .replace('/usr/local/sbin/netvm-wifi --prepare-radio', 'echo mac_prepared')
                     .replace('iw dev wlan0 set power_save off',':').replace('uname -r','echo 6-test-lts'))
        self.assertNotIn('/sbin/wpa_supplicant',self.script)
        self.assertNotIn('/usr/local/sbin/netvm-wifi',self.script)

    def probe(self,accepted):
        proc=subprocess.run(['/bin/sh','-c',self.script],capture_output=True,timeout=3,cwd=self.root)
        self.assertEqual(proc.returncode,0 if accepted else 1,proc.stderr)
        self.assertEqual(accepted,b'supplicant_called' in proc.stdout)
        if accepted:
            self.assertTrue(proc.stdout.startswith(b'mac_prepared\nsupplicant_called '))
        self.assertEqual(accepted,not (self.root/'run/netvm-radio-error').exists())

    def test_driver_rejection_stops_before_wpa(self):
        self.manifest.write_text(self.good)
        self.script=self.script.replace('echo mac_prepared','false')
        self.probe(False)
        self.assertIn('Wi-Fi MAC not confirmed',(self.root/'run/netvm-radio-error').read_text())

    def test_only_matching_receipt(self):
        self.probe(False)
        for incorrect in ('',self.good[:-1],self.good+'extra',self.good.replace('test_wifi','other'),
                          self.good.replace('v1234','v9999'),self.good.replace('6-test','old')):
            self.manifest.write_text(incorrect)
            self.probe(False)
        self.manifest.write_text(self.good)
        self.probe(True)
        self.manifest.write_text(self.good[:-1]+'linux-firmware-other\n')
        self.probe(True)

    def test_lab_requires_marker_and_virtual_radio(self):
        self.lab.touch()
        self.probe(False)
        (self.root/'sys/module/mac80211_hwsim').mkdir()
        self.probe(True)
        self.manifest.write_text(self.good)
        self.probe(False)
