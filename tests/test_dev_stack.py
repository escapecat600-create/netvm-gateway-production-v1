"""Development uses the real installer flow with fake host, network and guests."""
import fcntl
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import development
import endpoint
import first_setup as first
import setup_wifi
import ssh_access
import transition


class DevStack(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/'build').mkdir()
        (self.root/'socks-blocklist.txt').write_text('# no overrides\n')
        self.state = self.root/'terraform.tfstate'
        self.state.touch()
        self.before = {
            '-4':[dict(dst='default',dev='wifi0'),dict(dst='0.0.0.0/1',dev='tun0'),
                  dict(dst='128.0.0.0/1',dev='tun0')],
            '-6':[dict(dst='default',dev='wifi0')],
            'observed':{'-4':dict(rules=[dict(priority=1)],paths={'test':dict(dev='tun0')})}}
        self.ep = endpoint.Endpoint('10.137.0.64',23001)
        self.creds = dict(user='test',password='private-socks-value')
        self.network = dict(ssid='test',password='private-wifi-value')
        self.options = dict(adapter='1234:abcd',wifi=self.network,auth=self.creds)
        for module, name, value in ((first,'STATE',self.state),(first,'ROOT',self.root),
                                   (first.plan,'INFRA',self.root),(first.cold,'POWER',self.root/'power')):
            self.enterContext(patch.object(module,name,value))
        def fake(module, name, **kwargs):
            return self.enterContext(patch.object(module,name,**kwargs))
        self.enterContext(patch.dict(os.environ,SSH_CONNECTION=''))
        fake(sys.stdin,'isatty',return_value=True)
        fake(os,'geteuid',return_value=1000)
        fake(first.platform,'machine',return_value='x86_64')
        fake(Path,'is_char_device',return_value=True)
        self.keys = fake(first.admin_key,'prepare',return_value=self.root/'key.pub')
        fake(first.admin_key,'usable')
        self.services = fake(first,'services')
        self.existing = fake(first,'existing',return_value='fw-id')
        self.power = fake(first.cold,'state',return_value='running')
        self.deploy = fake(first,'deploy',side_effect=AssertionError('unexpected bootstrap'))
        self.run = fake(first,'run')
        self.connect = fake(first,'check_connectivity')
        self.routes = fake(first.lan,'routes',return_value=self.before)
        self.virsh = fake(first.lan,'virsh',return_value='sys-firewall')
        self.pair = fake(endpoint,'deployed',return_value=self.ep)
        self.guests = {'sys-firewall':'fw-id','sys-net':'net-id'}
        self.provision = fake(setup_wifi,'provision',return_value=self.guests)
        self.configure = fake(ssh_access,'main')
        self.route = fake(transition,'run',return_value=json.dumps([
            dict(dev='virbr-netvm',dst=self.ep.ip,prefsrc='10.137.0.2')]))
        self.probe = fake(transition,'probe')
        fake(first.socks_auth,'load',return_value=None)
        for name in ('prepare','switch','snapshot','check_links'):
            fake(transition,name,side_effect=AssertionError('Blind Host path'))

    def test_existing_freebsd_vpn_kept_and_separate_probes(self):
        first.setup(options=self.options,dev=True)
        self.existing.assert_called_once()
        self.keys.assert_called_once_with(create=False)
        self.assertFalse(self.services.call_args.kwargs['allow_start'])
        self.provision.assert_called_once_with(self.network,adapter='1234:abcd',baseline=self.before,
                                               firewall_uuid='fw-id')
        self.configure.assert_called_once_with(['configure'],options={'auth':self.creds},expected=self.guests)
        self.assertEqual(self.run.call_args.args,(str(first.SCRIPTS/'status_audit.sh'),'--dev'))
        self.assertNotIn('private-',str(self.run.call_args_list))
        self.probe.assert_called_once_with(self.ep)
        self.connect.assert_called_with(recovering=False)
        self.assertEqual(self.connect.call_count,4)

    def test_dev_never_installs_a_new_freebsd(self):
        self.state.unlink()
        with self.assertRaisesRegex(ValueError,'--setup'):
            first.setup(options=self.options,dev=True)
        self.keys.assert_not_called()
        self.services.assert_not_called()
        self.provision.assert_not_called()

    def test_no_wifi_on_first_start_stops_before_pci(self):
        with self.assertRaisesRegex(ValueError,'--wifi-ssid'):
            first.dev_stack({},self.before)
        self.provision.assert_not_called()

    def test_bad_blocklist_precedes_pci_and_wifi(self):
        (self.root/'socks-blocklist.txt').write_text('allow *\n')
        with self.assertRaisesRegex(ValueError,'socks-blocklist.txt'):
            first.dev_stack(self.options,self.before)
        self.provision.assert_not_called()
        self.configure.assert_not_called()

    def test_already_provisioned_can_use_saved_network_and_credentials(self):
        self.virsh.return_value='sys-firewall\nsys-net'
        first.dev_stack({},self.before)
        self.provision.assert_called_once_with(None,adapter=None,baseline=self.before,firewall_uuid=None)
        self.configure.assert_called_once_with(['configure'],options={'auth':None},expected=self.guests)

    def test_start_reuses_registered_stack_without_ansible_or_install(self):
        self.virsh.return_value='sys-firewall\nsys-net'
        self.power.return_value='shut off'
        self.provision.side_effect=lambda *a,**kw:self.route.assert_not_called()
        first.setup(start_only=True)
        self.keys.assert_called_once_with(create=False)
        self.assertFalse(self.services.call_args.kwargs['allow_start'])
        self.provision.assert_called_once_with(None,adapter=None,baseline=self.before,firewall_uuid='fw-id')
        self.route.assert_called_once()
        self.configure.assert_not_called()
        self.probe.assert_called_once_with(self.ep)
        self.assertEqual(self.run.call_args.args,(str(first.SCRIPTS/'status_audit.sh'),'--dev'))

    def test_start_never_creates_a_guest_or_changes_options(self):
        with self.assertRaisesRegex(ValueError,'--wifi-ssid'):
            first.setup(start_only=True)
        with self.assertRaisesRegex(ValueError,'--start'):
            first.setup(options=self.options,start_only=True)
        self.state.unlink()
        with self.assertRaisesRegex(ValueError,'--setup'):
            first.setup(start_only=True)
        self.provision.assert_not_called()
        self.configure.assert_not_called()

    def test_no_guest_changes_if_vpn_intercepts_the_proxy(self):
        self.route.return_value=json.dumps([dict(dev='tun0',dst=self.ep.ip,prefsrc='10.137.0.2')])
        with self.assertRaisesRegex(ValueError,'route to SOCKS'):
            first.dev_stack(self.options,self.before)
        self.provision.assert_not_called()

    def test_tunnel_loss_blocks_ansible_even_if_default_remains(self):
        self.routes.return_value={**self.before,'-4':self.before['-4'][:1]}
        with self.assertRaisesRegex(ValueError,'VPN'):
            first.dev_stack(self.options,self.before)
        self.configure.assert_not_called()
        self.run.assert_not_called()

    def test_failed_configure_still_checks_host_and_preserves_original_error(self):
        self.configure.side_effect=ValueError('guest failed')
        self.connect.side_effect=[None,RuntimeError('host failed')]
        with self.assertRaisesRegex(ValueError,'guest failed'):
            first.dev_stack(self.options,self.before)
        self.assertEqual(self.connect.call_count,2)
        self.run.assert_not_called()
        self.probe.assert_not_called()

    def test_failure_after_probe_is_not_success(self):
        self.connect.side_effect=[None,RuntimeError('host failed')]
        with self.assertRaisesRegex(RuntimeError,'host failed'):
            first.dev_stack(self.options,self.before)
        self.probe.assert_called_once()

    def test_root_check_is_not_enough(self):
        self.probe.side_effect=ValueError('user proxy blocked')
        with self.assertRaisesRegex(ValueError,'user proxy blocked'):
            first.dev_stack(self.options,self.before)
        self.assertEqual(self.connect.call_count,2)

    def test_status_timeout_suggests_only_audit_and_preserves_direct_check(self):
        self.run.side_effect=subprocess.CalledProcessError(1,'status_audit.sh')
        with self.assertRaisesRegex(RuntimeError,'status_audit.sh --dev'):
            first.dev_stack(self.options,self.before)
        self.assertEqual(self.connect.call_count,2)
        self.configure.assert_called_once()
        self.probe.assert_not_called()

    def transition_lock(self):
        lock = self.root/'transition.lock'
        lock.touch()
        lock.chmod(0o640)
        self.enterContext(patch.object(development,'LOCK',lock))
        self.enterContext(patch.object(transition,'STATE',self.root/'transition'))
        self.enterContext(patch.object(os,'umask'))
        # A regression to the old hard-coded open() must never touch /run.
        def local_open(path,*args,**kwargs):
            self.assertEqual(Path(path),lock)
            return open(path,*args,**kwargs)
        self.enterContext(patch.object(transition,'open',local_open,create=True))
        return lock

    def test_status_shares_viewer_lock_and_preserves_access_even_on_failure(self):
        lock = self.transition_lock()
        with lock.open('rb') as viewer, patch.object(transition,'status') as status, \
                patch.object(development,'check') as check, \
                patch.object(sys,'argv',['transition.py','status','bdf','id','group','path']):
            fcntl.flock(viewer,fcntl.LOCK_SH | fcntl.LOCK_NB)
            transition.main()
            status.assert_called_once()
            self.assertEqual(lock.stat().st_mode & 0o777,0o640)
            status.side_effect = ValueError('audit failed')
            with self.assertRaisesRegex(ValueError,'audit failed'):
                transition.main()
            self.assertEqual(lock.stat().st_mode & 0o777,0o640)
            # The failed status must have closed its own shared descriptor.
            fcntl.flock(viewer,fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                transition.main()
            self.assertEqual(status.call_count,2)
            check.assert_not_called()
            self.assertEqual(lock.stat().st_mode & 0o777,0o640)
            self.assertTrue(os.path.samestat(lock.stat(),os.fstat(viewer.fileno())))

    def test_preflight_and_cancelled_enable_keep_viewer_access(self):
        lock = self.transition_lock()
        with patch.object(transition,'prepare',return_value=({},self.guests)) as prepare, \
                patch('builtins.input',return_value='NO') as confirm:
            with patch.object(sys,'argv',['transition.py','--check','bdf','id','group','path']):
                transition.main()
            prepare.assert_called_once()
            confirm.assert_not_called()
            self.assertEqual(lock.stat().st_mode & 0o777,0o640)
            with patch.object(sys,'argv',['transition.py','enable','bdf','id','group','path']), \
                    self.assertRaisesRegex(ValueError,'Cancelled'):
                transition.main()
            confirm.assert_called_once()
            self.assertEqual(prepare.call_count,2)
            transition.switch.assert_not_called()
            self.assertFalse(transition.STATE.exists())
            self.assertEqual(lock.stat().st_mode & 0o777,0o640)
            with lock.open('rb') as viewer:
                fcntl.flock(viewer,fcntl.LOCK_SH | fcntl.LOCK_NB)

    def test_nested_dev_status_shares_transition_lock_but_refuses_guard(self):
        lock=self.root/'lock'
        lock.touch()
        with lock.open('rb') as outer, patch.object(development,'LOCK',lock), \
                patch.object(development,'check') as check, patch.object(transition,'status') as status, \
                patch.object(sys,'argv',['transition.py','dev-status','bdf','id','group','path']), \
                patch('os.umask'):
            fcntl.flock(outer,fcntl.LOCK_SH)
            transition.main()
            status.assert_called_once()
            check.side_effect=ValueError('guard active')
            with self.assertRaisesRegex(ValueError,'guard active'):
                transition.main()
            status.assert_called_once()
            fcntl.flock(outer,fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                transition.main()


class Services(unittest.TestCase):
    def test_no_firewalld_or_service_start_in_dev(self):
        with patch.object(first,'run'), patch.object(first,'active',side_effect=lambda u:u=='NetworkManager.service'), \
                patch.object(first.service_state,'inspect',return_value={'firewalld.service':{'ActiveState':'inactive'}}), \
                patch.object(first.service_state,'start') as start, self.assertRaisesRegex(ValueError,'firewalld'):
            first.services(None,allow_start=False)
        start.assert_not_called()
