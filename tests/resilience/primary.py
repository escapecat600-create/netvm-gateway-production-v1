"""Offline recovery contracts for the primary pair, host USB and Wi-Fi.

All sysfs trees, keys, profiles and locks belong to disposable fixtures.
Tests are run explicitly by the resilience suite, outside normal discovery.
"""
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from functools import partial
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import NAMESPACE_DNS, uuid5
import xml.etree.ElementTree as ET

import development
import endpoint
import firewall_start as firewall
import gateway_nodes as registry
import netvm_wifi as wifi
import parallel_route as route
import service_state
import setup_wifi as setup
import ssh_access as access
import wait_usb_adapter as waiter
import wifi_events

PRIMARY_UUID = str(uuid5(NAMESPACE_DNS, registry.PRIMARY))
UPLINK_UUID = str(uuid5(NAMESPACE_DNS, registry.UPLINK))


class Offline(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(redirect_stderr(StringIO()))
        for obj, name in ((subprocess, 'Popen'), (os, 'system'), (socket, 'socket'),
                          (setup.lan, 'run'), (setup.lan, 'virsh')):
            self.mock(obj, name, side_effect=AssertionError(f'Unexpected host operation: {name}'))

    def mock(self, obj, name, **kwargs):
        return self.enterContext(patch.object(obj, name, **kwargs))

    def clock(self, obj, tick=None):
        self.now = 0.0

        def advance(duration):
            self.assertGreater(duration, 0)
            self.now += duration
            self.assertLess(self.now, 200, 'Polling continued beyond the simulated deadline')
            if tick:
                tick()

        self.enterContext(patch.object(obj, 'time', SimpleNamespace(
            monotonic=lambda: self.now, sleep=advance)))
        return advance


class PrimaryRecovery(Offline):
    """The primary has stopped. Its uplink and selected registered peers are still live."""

    def model(self, *nodes):
        topology = firewall.topology
        self.before = {'-4': [{'dst': 'default', 'dev': 'primary'}], '-6': [], 'observed': {}}
        self.routes = self.mock(firewall.lan, 'routes', return_value=self.before)
        self.started = []
        self.lan = self.tmp/'virbr-netvm'
        (self.lan/'brif').mkdir(parents=True)
        record = dict(config=dict(USB_PCI_BDF='0000:03:00.1'), phase='started', uuid=UPLINK_UUID)
        alpine = ET.fromstring(f'''<domain><name>{registry.UPLINK}</name><uuid>{UPLINK_UUID}</uuid><devices>
          <interface type="network"><model type="virtio"/><target dev="vnet1"/>
            <mac address="52:54:00:11:22:33"/>
            <source network="netvm-wan" bridge="virbr-netwan"/></interface>
          <disk device="disk" type="file"><source file="{topology.disk.DISK}"/>
            <driver type="qcow2" name="qemu"/><target dev="vda" bus="virtio"/></disk>
          <hostdev type="pci" managed="yes"><source>
            <address domain="0" bus="3" slot="0" function="1"/></source></hostdev>
          </devices></domain>''')
        guests = {registry.UPLINK: alpine}
        self.bindings = {}
        for offset, node in enumerate(nodes):
            p = route.profiles.for_node(node.name)
            profile = dict(p.metadata(), uuid=str(uuid5(NAMESPACE_DNS, node.name)))
            binding = dict(primary_uuid=PRIMARY_UUID, net_uuid=UPLINK_UUID,
                           wan_peer=p.mac(profile['uuid'], 'alpine'))
            self.bindings[node.name] = binding
            self.mock(p, 'load', return_value=profile)
            self.mock(p, 'binding', return_value=binding)
            guests[p.NAME] = ET.fromstring(route.runtime._guest_xml(profile))
            peer = route.runtime._interface(profile, 'alpine')
            alpine.find('devices').append(peer)
            for index, nic in enumerate([peer, *guests[p.NAME].findall('devices/interface')], 2 + offset*3):
                bridge = 'virbr-netvm' if nic.find('source').get('network') == topology.LAN else p.BRIDGE
                nic.find('source').set('bridge', bridge)
                ET.SubElement(nic, 'target', dev=f'vnet{index}')
        def verify(profile, binding):
            node = route.profiles.for_profile(profile)
            return route.runtime.guest(guests[node.NAME], profile, binding)
        self.mock(route.runtime, 'check_link')
        self.filters = self.mock(route.runtime, 'verify_filters', side_effect=verify)
        for guest in guests.values():
            for nic in guest.findall('devices/interface'):
                root = self.tmp/nic.find('source').get('bridge')/'brif'
                (root/nic.find('target').get('dev')).mkdir(parents=True)
        xml = {name: ET.tostring(root, encoding='unicode') for name, root in guests.items()}
        # Prove before each scenario that the fixture passes the actual live NIC,
        # MAC, alias, UUID, PCI and bridge membership checks.
        topology.domain(xml[registry.UPLINK], registry.UPLINK, record['config']['USB_PCI_BDF'], live=True)
        members = topology.check_members
        members(xml.values(), self.tmp, parallel=tuple(node.link for node in nodes))
        self.mock(topology, 'check_members',
                  side_effect=partial(members, sysfs=self.tmp))

        def virsh(cmd, *args):
            if cmd == 'list':
                return '\n'.join(guests) if '--state-running' in args else ''
            if cmd == 'dumpxml':
                return xml[args[0]]
            if cmd == 'start':
                self.started.append(args[0])
                return ''
            return {'domstate': 'running', 'domuuid': PRIMARY_UUID}[cmd]

        self.mock(firewall.lan, 'virsh', side_effect=virsh)
        self.mock(topology, 'virsh', side_effect=virsh)
        self.addresses = []
        self.mock(firewall.lan, 'run', side_effect=lambda *cmd: json.dumps(
            record if cmd[-1] == '--resume-info' else [dict(ifname='virbr-netvm', addr_info=self.addresses)]))
        check = firewall.infra.check_free_address
        self.mock(firewall.infra, 'check_free_address',
                  side_effect=partial(check, bridge=self.lan))
        self.mock(endpoint, 'deployed', return_value=endpoint.LEGACY)
        self.mock(firewall, 'flags', return_value=dict(Autostart='disable', State='shut off'))
        self.mock(firewall, 'snapshot', return_value='<domain/>')
        self.mock(firewall.firewall_os, 'current', return_value='freebsd')
        self.mock(firewall.cold.plan, 'base', return_value=self.tmp/'base')
        self.mock(firewall.cold, 'state', return_value='running')
        for obj, name in ((firewall.cold, 'check_disk_chain'), (firewall.cold, 'check_image'),
                          (firewall, 'backup'), (firewall, 'compare')):
            self.mock(obj, name)
        self.probe = self.mock(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0))

    def test_only_alpine_survived(self):
        self.model()
        self.assertTrue(firewall.ensure_running(PRIMARY_UUID, self.before))
        self.assertEqual(self.started, [PRIMARY_UUID])

    def test_unregistered_lan_tap_blocks_restart(self):
        self.model()
        (self.lan/'brif/vnet77').mkdir()
        with self.assertRaises(ValueError):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)

    def test_default_route_changed_after_checks(self):
        self.model()
        self.routes.return_value = {**self.before, '-4': []}
        with self.assertRaisesRegex(ValueError, 'маршруты'):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)

    def test_registered_peer_survives_primary_restart(self):
        self.model(*registry.ADDITIONAL)
        try:
            firewall.ensure_running(PRIMARY_UUID, self.before)
        except ValueError as exc:
            self.fail(f'Cannot restart the primary with registered gateway TAPs: {exc}')
        self.assertEqual(self.started, [PRIMARY_UUID])

    def test_live_alpine_with_registered_peer_passes_bridge_check(self):
        self.model(*registry.ADDITIONAL)
        try:
            firewall.check_bridges()
        except ValueError as exc:
            self.fail(f'Live topology was independently validated but restart rejects it: {exc}')

    def test_registered_peer_does_not_authorize_another_tap(self):
        self.model(*registry.ADDITIONAL)
        (self.lan/'brif/vnet77').mkdir()
        with self.assertRaisesRegex(ValueError, 'vnet77'):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)

    def test_wrong_primary_binding_blocks_start(self):
        self.model(*registry.ADDITIONAL)
        self.bindings[registry.ADDITIONAL[-1].name]['primary_uuid'] = 'another'
        with self.assertRaisesRegex(ValueError, 'привязана'):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)

    def test_peer_filter_change_during_backup_blocks_start(self):
        self.model(*registry.ADDITIONAL)
        firewall.backup.side_effect = lambda *args: setattr(self.filters, 'side_effect', ValueError('filter drift'))
        with self.assertRaisesRegex(ValueError, 'filter drift'):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)

    def test_host_ip_conflict_blocks_restart_even_with_registered_peer(self):
        self.model(*registry.ADDITIONAL)
        self.addresses.append(dict(local=endpoint.LEGACY.ip))
        with self.assertRaisesRegex(ValueError, 'используется на Fedora'):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)

    def test_live_lan_arp_conflict_blocks_start(self):
        self.model(*registry.ADDITIONAL)
        self.probe.return_value.returncode = 1
        with self.assertRaisesRegex(ValueError, 'ARP'):
            firewall.ensure_running(PRIMARY_UUID, self.before)
        self.assertFalse(self.started)


def restart_with(node):
    def test(self):
        self.model(node)
        self.assertTrue(firewall.ensure_running(PRIMARY_UUID, self.before))
        self.assertEqual(self.started, [PRIMARY_UUID])
        self.assertEqual(set(firewall.check_bridges()), {node.name})
    return test


for gateway in registry.ADDITIONAL:
    setattr(PrimaryRecovery, 'test_restart_with_' + gateway.role.replace('-', '_'), restart_with(gateway))


class RadioHandoff(Offline):
    def setUp(self):
        super().setUp()
        # Reuse the existing sysfs fixture without importing its tests into this suite.
        source = Path(__file__).resolve().parents[1]/'test_dev_adapter.py'
        spec = spec_from_file_location('adapter_fixture', source)
        self.usb = module_from_spec(spec)
        with patch.object(sys, 'path', sys.path.copy()):
            spec.loader.exec_module(self.usb)
        self.rig = self.usb.Adapter()
        self.addCleanup(self.rig.doCleanups)
        self.rig.setUp()

    def busy_during_build(self, use_baseline):
        rig, usb = self.rig, self.usb
        rig.prepared()
        entry = setup.attached(usb.PORT, rig.table)[2]
        self.mock(setup, 'candidates', return_value={usb.BDF: entry})
        self.mock(waiter, 'wait', return_value=usb.PORT)
        self.mock(setup, 'controller', return_value=entry)
        self.mock(setup.wifi, 'select', return_value=usb.ALIAS)
        removed = self.mock(waiter, 'removed', side_effect=AssertionError(
            'Operator was asked to pull a radio with an active secondary IPv4 address'))

        def acquire_address(*args, **kwargs):
            rig.info.update(operstate='UP', flags=['UP', 'LOWER_UP'],
                            addr_info=[{'family': 'inet', 'local': '192.0.2.3'}])
            rig.table = {**rig.table, '-4': [*rig.table['-4'], {'dst': '192.0.2.0/24', 'dev': 'guest0'}]}
            rig.routes.return_value = rig.table

        rig.run.side_effect = acquire_address
        with self.assertRaisesRegex(ValueError, 'Не извлекайте'):
            setup.stage(baseline=rig.table if use_baseline else None)
        removed.assert_not_called()
        rig.enroll.assert_not_called()
        self.assertNotIn('Выньте', self.out.getvalue())

    def test_first_setup_refuses_radio_that_acquired_address(self):
        self.busy_during_build(False)

    def test_dev_refuses_radio_that_acquired_address(self):
        self.busy_during_build(True)

    def test_resume_vm_starts_during_stability_check(self):
        rig = self.rig
        record = rig.resume_record()
        rig.guest.side_effect = ['<domain><uuid>123</uuid></domain>', 'running']
        with self.assertRaisesRegex(ValueError, 'Изменились'):
            setup.resume_adapter(record, rig.table)
        rig.remove.assert_not_called()
        rig.check.assert_not_called()

    def test_resume_controller_no_longer_empty_after_removal(self):
        rig = self.rig
        record = rig.resume_record()
        rig.check.side_effect = ValueError('xHCI busy')
        with self.assertRaisesRegex(ValueError, 'xHCI busy'):
            setup.resume_adapter(record, rig.table)
        rig.remove.assert_called_once()
        rig.enroll.assert_not_called()
        rig.run.assert_not_called()


class UsbTiming(Offline):
    def removal(self, at, replug=None):
        device = self.tmp/'5-6'
        device.mkdir()

        def tick():
            if self.now >= at and (replug is None or self.now < replug):
                if device.exists():
                    device.rmdir()
            else:
                device.mkdir(exist_ok=True)

        self.clock(waiter, tick)
        waiter.removed('5-6:1.0', self.tmp)
        self.assertFalse(device.exists())
        self.assertGreaterEqual(self.now, at+3, 'USB absence must be stable for three seconds')

    def test_normal_removal(self):
        self.removal(30)
        self.assertLessEqual(self.now, 34)

    def test_missing_observations_do_not_count_toward_quiet_period(self):
        advance = self.clock(waiter)
        waiter.time.sleep = lambda seconds: advance(seconds+5 if self.now == 0 else seconds)
        waiter.removed('5-6:1.0', self.tmp)
        self.assertGreaterEqual(self.now, 8.5)

    def test_transient_disconnect_does_not_authorize_handoff(self):
        with self.assertRaises(ValueError):
            self.removal(10, replug=12)

    def test_late_removal_is_not_reported_as_still_plugged(self):
        # A separate stability timeout is safe. A false "still plugged" is not.
        try:
            self.removal(88)
        except ValueError as exc:
            self.assertFalse((self.tmp/'5-6').exists())
            self.assertNotIn('остался подключён', str(exc))


class WifiPolling(Offline):
    def responses(self, *, ready=None, pause=False):
        advance = self.clock(access)

        def reply(cmd, *, timeout, **kwargs):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(self.now+timeout, 45.0001)
            if timeout < .63:
                advance(timeout)
                raise subprocess.TimeoutExpired(cmd, timeout)
            advance(.63)
            if ready is not None and self.now >= ready:
                return subprocess.CompletedProcess(cmd, 0, b'NETVM_WIFI_OK\n', b'')
            return subprocess.CompletedProcess(cmd, 1, b'', b'DHCP lease missing\n')

        if pause:
            access.time.sleep = lambda seconds: advance(seconds+60)
        return self.mock(subprocess, 'run', side_effect=reply)

    def test_late_dhcp_confirmation_succeeds(self):
        self.responses(ready=41)
        access.wifi_request(['ssh-fixture'], wait_saved=True)
        self.assertTrue(41 <= self.now <= 45)

    def test_last_short_ssh_timeout_preserves_dhcp_diagnosis(self):
        self.responses()
        with self.assertRaisesRegex(ValueError, 'DHCP'):
            access.wifi_request(['ssh-fixture'], wait_saved=True)
        self.assertLessEqual(self.now, 45)

    def test_pause_past_deadline_does_not_launch_more_ssh(self):
        run = self.responses(pause=True)
        with self.assertRaisesRegex(ValueError, 'DHCP'):
            access.wifi_request(['ssh-fixture'], wait_saved=True)
        run.assert_called_once()

    def test_lost_reply_to_apply_never_replays_credentials(self):
        run = self.mock(subprocess, 'run', side_effect=subprocess.TimeoutExpired('fixture', 100))
        with self.assertRaisesRegex(ValueError, 'SSH'):
            access.wifi_request(['ssh-fixture'], dict(ssid='test-only', password='fixture-only'), wait_saved=True)
        run.assert_called_once()
        self.assertNotIn('test-only', self.out.getvalue())
        self.assertNotIn('fixture-only', self.out.getvalue())


class WifiRollback(Offline):
    def setUp(self):
        super().setUp()
        self.clock(wifi)
        self.config = self.tmp/'wifi.conf'
        self.old = wifi.profile(wifi.Network('61', '1'*64), 'a'*32)
        self.new = wifi.Network('62', '2'*64)
        self.config.write_text(self.old)
        self.reloaded = []
        self.enterContext(patch.multiple(wifi, CONFIG=self.config, LEASE=self.tmp/'lease'))
        self.mock(wifi, 'status', return_value={})
        self.mock(wifi, 'connection_issue', return_value=None)
        self.ready = self.mock(wifi, 'wait_ready')
        self.mock(wifi.secrets, 'token_hex', return_value='b'*32)
        self.wpa = self.mock(wifi, 'control', side_effect=self.control)

    def control(self, cmd):
        if cmd == 'RECONFIGURE':
            self.reloaded.append(self.config.read_text())
        return '1' if cmd == 'ADD_NETWORK' else 'OK'

    def test_confirmed_change_is_persisted(self):
        wifi.configure(self.new)
        self.assertTrue(self.config.read_text() == wifi.profile(self.new, 'b'*32))
        self.assertFalse(self.reloaded)

    def test_stale_lease_blocks_switch_and_restores_profile(self):
        wifi.LEASE.touch()
        with self.assertRaisesRegex(wifi.WifiError, 'Previous DHCP lease'):
            wifi.configure(self.new)
        self.assertFalse(any(c.args[0].startswith('SELECT_NETWORK') for c in self.wpa.call_args_list))
        self.assertTrue(self.reloaded == [self.old])

    def interruption(self, after):
        replace = os.replace
        triggered = False

        def interrupt_once(src, dst):
            nonlocal triggered
            if triggered or dst != self.config:
                return replace(src, dst)
            triggered = True
            if after:
                replace(src, dst)
            wifi.interrupted(None, None)

        self.mock(os, 'replace', side_effect=interrupt_once)
        with self.assertRaises(wifi.WifiError):
            wifi.configure(self.new)
        self.assertTrue(triggered)
        self.assertTrue(self.config.read_text() == self.old and self.reloaded == [self.old],
                        'An interrupted apply must restore the previous disk and WPA profile')

    def test_interruption_before_profile_rename(self):
        self.interruption(False)

    def test_interruption_after_profile_rename(self):
        self.interruption(True)

    def test_directory_sync_failure_rolls_back_both_profiles(self):
        sync = self.mock(os, 'fsync', side_effect=[None, OSError('directory sync failed'), None, None])
        with self.assertRaisesRegex(wifi.WifiError, 'Cannot save'):
            wifi.configure(self.new)
        self.assertEqual(sync.call_count, 4)
        self.assertTrue(self.config.read_text() == self.old and self.reloaded == [self.old])

    def test_external_profile_edit_is_not_overwritten_or_reloaded(self):
        self.ready.side_effect = lambda *args: self.config.write_text('external change')
        with self.assertRaisesRegex(wifi.WifiError, 'recovery'):
            wifi.configure(self.new)
        self.assertTrue(self.config.read_text() == 'external change')
        self.assertFalse(self.reloaded)


class ExclusiveSetup(Offline):
    def cli_during_setup(self, operation):
        ep = endpoint.LEGACY
        key = self.tmp/'key.pub'
        key.with_suffix('').touch()
        for host, ip in [(registry.PRIMARY, ep.ip), (registry.UPLINK, access.NET)]:
            (self.tmp/host).write_text(f'{ip} ssh-ed25519 AAAA\n')
        self.enterContext(patch.object(service_state, 'BUILD', self.tmp))
        self.enterContext(patch.object(service_state, 'HOST_LOCK', self.tmp/'host.lock'))
        service_state.HOST_LOCK.touch()
        self.enterContext(service_state.setup_lock())
        with self.assertRaisesRegex(ValueError, 'Уже выполняется'):
            with service_state.setup_lock():
                self.fail('Exclusive fixture lock was not held')
        self.enterContext(patch.object(sys, 'argv', ['ssh_access.py', operation]))
        self.mock(access.cli_options, 'consume', return_value={'wifi': dict(ssid='test-only', password='fixture-only')})
        self.mock(development, 'development', return_value=nullcontext())
        self.mock(access.admin_key, 'prepare', return_value=key)
        self.mock(access.admin_key, 'public_key', return_value=key)
        self.mock(access.admin_key, 'usable', return_value=nullcontext())
        self.mock(endpoint, 'deployed', return_value=ep)
        self.mock(access.firewall_os, 'system', return_value=SimpleNamespace(seed=True))
        self.mock(access.verify, 'pin_path', side_effect=lambda uid: self.tmp/uid)
        self.mock(access.verify, 'accepted')
        self.mock(wifi_events, 'observe_wifi', return_value=nullcontext())
        self.mock(subprocess, 'check_output', side_effect=lambda cmd, **kw: cmd[-1])
        run = self.mock(subprocess, 'run', side_effect=ValueError('guest access during setup'))
        with self.assertRaises(SystemExit) as result:
            runpy.run_path(access.__file__, run_name='__main__')
        self.assertFalse(run.called, f'{operation} reached guest SSH while the setup lock was held')
        self.assertIn('Уже выполняется', str(result.exception))

    def test_wifi_excluded_during_setup(self):
        self.cli_during_setup('wifi')

    def test_configure_excluded_during_setup(self):
        self.cli_during_setup('configure')
