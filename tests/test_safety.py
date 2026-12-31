"""Offline regression tests. No system networking or hypervisor commands."""
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import subprocess
import unittest
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import endpoint
import guard
import pci_audit as pci
import recovery
import profiles
import topology
import uplink
import transition as tx
from transition import snapshot as original_snapshot


TEST_EP = endpoint.Endpoint('10.137.0.198',38506)


class Hardware(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.dev = root / 'pci0000:00/0000:00:02.0/0000:42:00.4'
        self.dev.mkdir(parents=True)
        for key, value in dict(vendor='0x1234', device='0xabcd', subsystem_vendor='0x1234',
                               subsystem_device='0x5678', reset_method='pm',
                               **{'class': '0x0c0330'}).items():
            (self.dev / key).write_text(value)
        self.port = self.dev / 'usb7/7-0:1.0/usb7-port1'
        self.port.mkdir(parents=True)
        (self.dev / 'usb7/maxchild').write_text('1')
        (self.port / 'connect_type').write_text('hotplug')
        (root / 'xhci_hcd').mkdir()
        (self.dev / 'driver').symlink_to(root / 'xhci_hcd')
        self.members = root / '17/devices'
        self.members.mkdir(parents=True)
        (self.members / self.dev.name).symlink_to(self.dev)
        (self.dev / 'iommu_group').symlink_to(self.members.parent)
        self.enterContext(patch.object(pci, 'PCI', self.dev.parent))
        self.enterContext(patch.object(pci.subprocess, 'check_output',
                                       return_value=self.dev.name + ' USB [1234:abcd]'))
        self.enterContext(patch.object(pci, 'kernel_safety'))
        self.config = pci.inspect(self.dev)

    def test_unavailable_ports(self):
        for kind in ('hardwired', 'not used', 'unsupported'):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                (self.port / 'connect_type').write_text(kind)
                pci.check(self.config)

    def test_missing_port(self):
        (self.dev / 'usb7/maxchild').write_text('2')
        with self.assertRaises(ValueError):
            pci.check(self.config)

    def test_cross_controller_peer(self):
        (self.port / 'peer').symlink_to(self.dev.parent)
        with self.assertRaises(ValueError):
            pci.check(self.config)

    def test_port_pair(self):
        other = self.dev / 'usb8/8-0:1.0/usb8-port1'
        other.mkdir(parents=True)
        (self.dev / 'usb8/maxchild').write_text('1')
        (other / 'connect_type').write_text('hotplug')
        (other / 'peer').symlink_to(self.port)
        (self.port / 'peer').symlink_to(other)
        self.assertEqual(pci.check(self.config), self.config)

    def profile_setup(self):
        self.mode = self.enterContext(patch('development.development'))
        root = self.dev.parents[2]
        self.enterContext(patch.object(profiles, 'STORE', root/'.hardware-profiles'))
        self.enterContext(patch.object(profiles, 'ROOT', root))
        self.enterContext(patch('builtins.input', return_value='y'))
        return root

    def test_local_enrollment(self):
        root = self.profile_setup()
        project = Path(__file__).resolve().parents[1]
        (root/'config.env').write_bytes((project/'config.env').read_bytes())
        (root/'scripts').mkdir()
        for filename in ('profiles.py', 'pci_audit.py', 'locations.py', 'endpoint.py'):
            (root/'scripts'/filename).write_bytes((project/'scripts'/filename).read_bytes())
        def load():
            return subprocess.run(['bash','-euc','source ./config.env; echo "$USB_PCI_BDF|$USB_PCI_PATH|$SOCKS_PORT"'],
                                  cwd=root, capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(load(), '||41080')
        profiles.execute('create', 'one', self.dev.name)
        self.assertEqual(load(), '||41080')
        profiles.execute('select', 'one')
        self.assertEqual(load(), f"{self.dev.name}|{self.config['USB_PCI_PATH']}|41080")
        subprocess.run(['bash','-euc','source ./config.env; netvm_lock_profile'], cwd=root, check=True)
        pci.enroll(self.dev.name)
        self.assertEqual(load(), f"{self.dev.name}|{self.config['USB_PCI_PATH']}|41080")

    def test_restore_inactive_and_conflict(self):
        root = self.profile_setup()
        profiles.execute('create', 'one', self.dev.name)
        profiles.execute('select', 'one')
        backup = root/'copy.json'
        profiles.execute('backup', file=backup)
        with self.assertRaises(FileExistsError):
            profiles.execute('backup', file=backup)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        path = profiles.STORE/(profiles.machine()+'.json')
        path.unlink()
        profiles.execute('restore', file=backup)
        state = json.loads(path.read_text())
        self.assertIsNone(state['active'])
        self.assertEqual(state['profiles']['one'], self.config)
        state['profiles']['one']['USB_IOMMU_GROUP'] = '99'
        backup.write_text(json.dumps(state))
        previous = path.read_bytes()
        with self.assertRaises(ValueError):
            profiles.execute('restore', file=backup)
        self.assertEqual(path.read_bytes(), previous)

    def test_different_machine(self):
        root = self.profile_setup()
        profiles.execute('create', 'one', self.dev.name)
        profiles.execute('backup', file=root/'copy')
        with patch.object(profiles, 'machine', return_value='another'):
            with self.assertRaises(ValueError):
                profiles.execute('select', 'one')
            with self.assertRaises(ValueError):
                profiles.execute('restore', file=root/'copy')

    def test_profile_selection_rechecks_hardware(self):
        self.profile_setup()
        for name in ('one', 'two'):
            profiles.execute('create', name, self.dev.name)
        profiles.execute('select', 'one')
        (self.dev/'usb7/7-1').mkdir()
        with self.assertRaises(ValueError):
            profiles.execute('select', 'two')
        self.assertEqual(json.loads(next(profiles.STORE.glob('*.json')).read_text())['active'], 'one')

    def test_busy_profiles(self):
        self.profile_setup()
        profiles.execute('create', 'one', self.dev.name)
        with (profiles.STORE/'lock').open() as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            with self.assertRaises(BlockingIOError):
                profiles.execute('select', 'one')
        profiles.execute('select', 'one')

    def test_profile_requires_development(self):
        self.profile_setup()
        profiles.execute('create','one',self.dev.name)
        self.mode.side_effect=ValueError('restore')
        with self.assertRaisesRegex(ValueError,'restore'):
            profiles.execute('select','one')
        self.assertIsNone(json.loads(next(profiles.STORE.glob('*.json')).read_text())['active'])

    def test_import_legacy(self):
        root = self.profile_setup()
        old = root/'hardware.local.env'
        old.write_text(''.join(f'{k}={v}\n' for k,v in self.config.items()))
        profiles.execute('import-legacy', 'old')
        profiles.execute('verify', 'old')
        old.write_text('SOCKS_PORT=1\n')
        with self.assertRaises(ValueError):
            profiles.execute('import-legacy', 'bad')
        with self.assertRaises(ValueError):
            profiles.execute('create', '../bad', self.dev.name)

    def test_group_neighbor(self):
        (self.members / 'other').touch()
        with self.assertRaises(ValueError):
            pci.check(self.config)

    def test_anonymous_usb(self):
        (self.dev / 'usb7/7-1').mkdir()
        with self.assertRaises(ValueError):
            pci.check(self.config)

    def test_renumbering(self):
        for key in self.config:
            with self.subTest(key=key), self.assertRaises((ValueError, FileNotFoundError)):
                pci.check({**self.config, key: '0000:43:00.4'})

    def test_bus_only_reset(self):
        (self.dev / 'reset_method').write_text('bus')
        with self.assertRaises(ValueError):
            pci.check(self.config)


class Wiring(unittest.TestCase):
    def test_next_boot_autostart_always_blocks_including_migration(self):
        for name in ('sys-net','sys-firewall'):
            with self.subTest(name=name),tempfile.TemporaryDirectory() as tmp:
                directory=Path(tmp)
                (directory/(name+'.xml.once')).symlink_to(directory/'missing')
                for migration in (False,True):
                    with self.assertRaisesRegex(ValueError,'одноразовый автозапуск '+name):
                        topology.check_autostart(directory,allow_existing_freebsd=migration)

    def test_autostart_even_broken_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            topology.check_autostart(directory)
            (directory / 'sys-firewall.xml').symlink_to(directory / 'missing')
            with self.assertRaisesRegex(ValueError,'--disable-freebsd-autostart'):
                topology.check_autostart(directory)
            topology.check_autostart(directory,allow_existing_freebsd=True)
            (directory / 'sys-net.xml').symlink_to(directory / 'missing')
            with self.assertRaisesRegex(ValueError,'sys-net'):
                topology.check_autostart(directory,allow_existing_freebsd=True)

    def test_pci_xml(self):
        xml = """<domain><name>sys-net</name><devices>
          <disk type="file" device="disk"><source file="/var/lib/libvirt/images/sys-net.qcow2"/>
          <driver type="qcow2" name="qemu"/><target dev="vda" bus="virtio"/></disk>
          <interface type="network"><model type="virtio"/><source network="netvm-wan"/></interface>
          <hostdev type="pci" managed="yes"><source>
          <address domain="0x0000" bus="0x42" slot="0x00" function="0x4"/>
          </source></hostdev></devices></domain>"""
        topology.domain(xml, 'sys-net', '0000:42:00.4')
        for change in (('0x42', '0x43'), ('pci', 'usb'), ('netvm-wan', 'netvm-isolated')):
            with self.assertRaises(ValueError):
                topology.domain(xml.replace(*change), 'sys-net', '0000:42:00.4')

    def test_wan(self):
        xml = '<network><name>netvm-wan</name><bridge name="virbr-netwan"/>{}</network>'
        topology.network(xml.format(''), topology.WAN)
        for extra in ('<ip/>', '<forward mode="nat"/>', '<dhcp/>'):
            with self.assertRaises(ValueError):
                topology.network(xml.format(extra), topology.WAN)

    def test_guard(self):
        def rule(dev, *fields):
            expr = [guard.match({'meta': {'key': 'oifname'}}, dev)]
            for proto, key, val in fields:
                expr.append(guard.match(guard.payload(proto, key), val))
            return {'rule': {'chain': 'output', 'expr': expr + [{'accept': None}]}}
        items = [{'table': {}}, {'chain': dict(name='output', type='filter', hook='output',
                                              prio=-150, policy='drop')}, rule('lo'),
                 rule('virbr-netvm', ('ip','saddr','10.137.0.2'), ('ip','daddr',TEST_EP.ip),
                      ('tcp','dport',TEST_EP.port))]
        guard.validate(items,TEST_EP)
        token = '1'*32
        name = recovery.guard_chain(token)
        self.assertEqual(guard.rules(token,TEST_EP).count(name),3)
        owned = json.loads(json.dumps(items).replace('"output"', '"'+name+'"'))
        owned[1]['chain']['hook']='output'
        guard.validate(owned,TEST_EP,name)
        profiles={'wifi0':dict(families=['-4','-6'])}
        batch,extra=recovery.lease_rules(profiles,token)
        self.assertEqual(batch.count('oifname @lease'),8)
        self.assertEqual(batch.count('"wifi0" timeout'),2)
        self.assertIn('udp sport 68 udp dport 67 accept',batch)
        self.assertIn('udp sport 546 udp dport 547 accept',batch)
        with self.assertRaises(ValueError):
            recovery.lease_rules({'bad*':profiles['wifi0']},token)
        with self.assertRaises(ValueError):
            guard.validate(owned,TEST_EP,recovery.guard_chain('2'*32))
        with self.assertRaises(ValueError):
            guard.validate(items + [rule('eth0')],TEST_EP)
        items[-1]['rule']['expr'].pop(-2)
        with self.assertRaises(ValueError):
            guard.validate(items,TEST_EP)


class Cutover(unittest.TestCase):
    @staticmethod
    def uplink(dev,uid,family):
        route = recovery.route_fields(dict(dev=dev,dst='default'))
        paths = {addr:route for addr in recovery.TARGETS[family]}
        return dict(uuid=uid,families=[family],routes={family:route},
                    context={family:dict(rules=[dict(table='main')],paths=paths)})

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profiles = {'wifi0': self.uplink('wifi0','test','-4')}
        self.enterContext(patch.object(recovery,'routing_context',side_effect=lambda families,_: {
            f:self.snapshot.return_value[device]['context'][f]
            for f,(device,entry) in families.items()}))
        for module in (tx, recovery):
            self.enterContext(patch.multiple(module, STATE=self.root, MARKER=self.root/'enabled'))
        self.enterContext(patch.object(tx, 'BACKUP', self.root/'recovery.py'))
        for name in ('run', 'links', 'probe', 'snapshot', 'confirm', 'defaults', 'signal'):
            setattr(self, name, self.enterContext(patch.object(tx, name)))
        self.enterContext(patch.object(guard, 'exists', return_value=False))
        self.guard = self.enterContext(patch.object(guard, 'verify_guard',return_value=41))
        self.endpoint = self.enterContext(patch.object(endpoint,'deployed',return_value=TEST_EP))
        self.token='a'*32
        (self.root/'token').write_text(self.token)
        (self.root/'disconnecting').write_text('["wifi0"]')
        recovery.record_filter(self.token,'guarded',TEST_EP,41)
        self.inspect = self.enterContext(patch.object(recovery,'inspect_guard',return_value=(41,'')))
        self.batch = self.enterContext(patch.object(recovery,'batch'))
        self.ownership = self.enterContext(patch.object(recovery, 'strict_guard',return_value=41))
        self.online = self.enterContext(patch.object(recovery, 'check_connectivity'))
        self.cmd = self.enterContext(patch.object(recovery, 'command'))
        self.routes = self.enterContext(patch.object(recovery, 'defaults', return_value=[('-4', {'dev':'wifi0','dst':'default'})]))
        self.enterContext(patch.object(recovery.time, 'sleep'))
        self.enterContext(patch.object(tx, 'check_links'))
        self.has_guard = True
        self.active_uuid = ''
        self.cmd.side_effect = self.recovery_command
        self.snapshot.return_value = self.profiles
        self.defaults.return_value = []
        self.run.side_effect = lambda *args, **kwargs: 'test' if args[0]=='nmcli' else 'active'

    def recovery_command(self, *args):
        if args[:2] == ('nft', 'delete'):
            self.has_guard = False
        elif args[0] == 'nft':
            table = {'table': {'name':'netvm_guard', 'family':'inet'}}
            return json.dumps({'nftables': [table] if self.has_guard else []})
        elif 'up' in args:
            self.active_uuid = 'test'
        return self.active_uuid

    def test_extra_exit_before_or_during_dhcp(self):
        original = [('-4',dict(dev='wifi0',dst='default'))]
        changed = original + [('-4',dict(dev='eth0',dst='default'))]
        for rows in ([changed], [[], original, changed]):
            self.active_uuid = ''
            (self.root/'restore').write_text(json.dumps(self.profiles))
            self.routes.side_effect = rows
            with self.assertRaisesRegex(RuntimeError,'Неожиданный выход'):
                recovery.restore()
            self.assertTrue(self.has_guard)
            self.assertTrue((self.root/'restore').exists())
        self.routes.side_effect = None
        recovery.restore()
        self.assertFalse(self.has_guard)

    def test_uuid_conflict_and_retry(self):
        tx.MARKER.write_text(json.dumps(self.profiles))
        self.active_uuid = 'other'
        with self.assertRaisesRegex(RuntimeError,'Unexpected active profile'):
            recovery.restore()
        self.assertTrue(self.has_guard)
        self.assertTrue((self.root/'restore').exists())
        self.active_uuid = 'test'
        recovery.restore()
        self.assertFalse(self.has_guard)

    def test_wrong_owner_never_opens(self):
        (self.root/'pending').write_text(json.dumps(self.profiles))
        self.ownership.side_effect = ValueError('wrong token')
        with self.assertRaisesRegex(ValueError,'wrong token'):
            recovery.restore()
        self.assertTrue(self.has_guard)
        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))

    def test_no_disconnect_verifies_https(self):
        self.active_uuid='test'
        (self.root/'pending').write_text(json.dumps(self.profiles))
        (self.root/'disconnecting').write_text('[]')
        self.online.side_effect=RuntimeError('offline')
        with self.assertRaisesRegex(RuntimeError,'offline'):
            recovery.restore()
        self.assertFalse(self.has_guard)
        self.assertTrue((self.root/'restore').exists())
        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))

    def test_unavailable_nm_preserves_guard(self):
        (self.root/'pending').write_text(json.dumps(self.profiles))
        self.cmd.side_effect=subprocess.TimeoutExpired('nmcli',10)
        with self.assertRaises(subprocess.TimeoutExpired):
            recovery.restore()
        self.ownership.assert_not_called()
        self.assertTrue(self.has_guard)

    def test_timer_failed(self):
        self.run.side_effect = None
        self.run.return_value = 'inactive'
        with self.assertRaises(ValueError):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(any(c.args[0] in ('nft','nmcli') for c in self.run.call_args_list))

    def test_proxy_lost_during_rollback_setup(self):
        self.probe.side_effect = ValueError('SOCKS')
        with self.assertRaisesRegex(ValueError, 'SOCKS'):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(any(c.args[0] in ('nft', 'nmcli') for c in self.run.call_args_list))
        self.cmd.assert_not_called()
        self.assertFalse((self.root/'pending').exists())

    def test_failed_probe_after_disconnect(self):
        self.probe.side_effect = [None, None, ValueError('SOCKS')]
        with self.assertRaises(ValueError):
            tx.switch(self.profiles,TEST_EP)
        self.assertIn(call('nft','delete','table','inet','handle','41'), self.cmd.call_args_list)
        self.assertIn(call('nmcli','-w','30','connection','up','uuid','test','ifname','wifi0'), self.cmd.call_args_list)
        self.assertFalse(tx.MARKER.exists())

    def test_guard_failed_before_disconnect(self):
        self.active_uuid = 'test'
        self.guard.side_effect = ValueError('guard')
        with self.assertRaises(ValueError):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(any(c.args[0]=='nmcli' for c in self.run.call_args_list))

    def test_ipv6_default(self):
        self.defaults.return_value = [('-6', {'dev':'wifi0','dst':'default'})]
        with self.assertRaises(ValueError):
            tx.switch(self.profiles,TEST_EP)
        self.confirm.assert_not_called()

    def test_timeout(self):
        self.confirm.side_effect = InterruptedError()
        with self.assertRaises(InterruptedError):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(tx.MARKER.exists())
        self.cmd.assert_called()

    def test_timer_cannot_finish_failed_manual_restore(self):
        tx.switch(self.profiles,TEST_EP)
        token = (self.root/'token').read_text()
        self.active_uuid='new'
        with self.assertRaisesRegex(RuntimeError,'Unexpected active profile'):
            recovery.restore()
        self.active_uuid='test'
        self.cmd.reset_mock()
        recovery.restore(token)
        self.cmd.assert_not_called()
        self.assertTrue(self.has_guard)
        self.assertTrue((self.root/'restore').exists())
        recovery.restore()
        self.assertFalse(self.has_guard)

    def test_automatic_recovery_keeps_timer_on_failure(self):
        self.confirm.side_effect=InterruptedError()
        self.online.side_effect=RuntimeError('offline')
        with self.assertRaisesRegex(RuntimeError,'offline'):
            tx.switch(self.profiles,TEST_EP)
        self.assertTrue((self.root/'pending').exists())
        self.online.side_effect=None
        self.cmd.reset_mock()
        recovery.restore((self.root/'token').read_text())
        self.assertFalse((self.root/'pending').exists())
        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))

    def test_missing_table_never_activates(self):
        self.has_guard=False
        (self.root/'pending').write_text(json.dumps(self.profiles))
        self.routes.return_value.append(('-4',dict(dev='other',dst='default')))
        with self.assertRaisesRegex(RuntimeError,'Неожиданный выход'):
            recovery.restore()
        self.routes.return_value=[]
        with self.assertRaisesRegex(RuntimeError,'Ожидался активный фильтр'):
            recovery.restore()
        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))
        self.online.assert_not_called()

    def test_manual_verification_cannot_open_or_reconnect(self):
        journal=self.root/'restore'
        journal.write_text(json.dumps(self.profiles))
        with patch.object(sys.stdin,'isatty',return_value=True),patch.dict(os.environ,SSH_CONNECTION=''):
            with self.assertRaisesRegex(RuntimeError,'remains installed'):
                recovery.verify_open()
            self.has_guard=False
            with self.assertRaisesRegex(RuntimeError,'Unexpected active profile'):
                recovery.verify_open()
            self.online.assert_not_called()
            self.assertTrue(journal.exists())
            self.active_uuid='test'
            recovery.verify_open()
        self.assertFalse(journal.exists())
        self.online.assert_called_once()
        self.assertFalse(any('up' in c.args or 'delete' in c.args for c in self.cmd.call_args_list))

    def test_failed_install_no_change(self):
        self.has_guard=False
        self.active_uuid='test'
        (self.root/'pending').write_text(json.dumps(self.profiles))
        (self.root/'disconnecting').write_text('[]')
        recovery.record_filter(self.token,'prepared',TEST_EP)
        recovery.restore(self.token)
        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))
        self.online.assert_called_once()

    def test_ambiguous_status_not_ok(self):
        tx.MARKER.write_text(json.dumps(self.profiles))
        (self.root/'restore').write_text('{}')
        with self.assertRaisesRegex(ValueError,'один снимок'):
            tx.status({},TEST_EP)
        self.probe.assert_not_called()

    def test_endpoint_drift_before_install_or_commit(self):
        other = TEST_EP._replace(port=TEST_EP.port+1)
        self.endpoint.return_value = other
        with self.assertRaisesRegex(ValueError,'SOCKS'):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(any(c.args[:2]==('nft','-f') for c in self.run.call_args_list))
        self.assertFalse((self.root/'pending').exists())
        self.endpoint.side_effect = [TEST_EP,TEST_EP,other]
        with self.assertRaisesRegex(ValueError,'SOCKS'):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(tx.MARKER.exists())
        self.assertFalse(self.has_guard)
        self.assertEqual(self.inspect.call_args.args[2],TEST_EP)
        self.online.assert_called_once()

    def test_status_uses_current_pair_but_recovery_uses_original(self):
        tx.switch(self.profiles,TEST_EP)
        other = TEST_EP._replace(ip='10.137.0.4')
        with self.assertRaisesRegex(ValueError,'SOCKS'):
            tx.status({},other)
        self.endpoint.side_effect = AssertionError('Standalone rollback accessed project settings')
        recovery.restore()
        self.assertTrue(all(c.args[2]==TEST_EP for c in self.inspect.call_args_list))
        self.assertEqual(self.ownership.call_args.args[2],TEST_EP)
        self.assertFalse(self.has_guard)

    def test_bad_socket_journal_never_authorizes_activation(self):
        tx.MARKER.write_text(json.dumps(self.profiles))
        path=self.root/'filter.json'
        original=json.loads(path.read_text())
        for raw in (json.dumps({k:v for k,v in original.items() if k!='port'}),
                    json.dumps(dict(original,port=1024)),json.dumps(dict(original,ip='10.137.0.2')),
                    '{"port":24894,'+json.dumps(original)[1:]):
            path.write_text(raw)
            with self.assertRaises(ValueError):
                recovery.restore()
            self.assertTrue(tx.MARKER.exists())
        self.cmd.assert_not_called()

    def test_incomplete_recovery_copy_prevents_commit(self):
        self.confirm.side_effect = lambda: tx.BACKUP.write_text('broken')
        with self.assertRaisesRegex(ValueError,'копия восстановления'):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(tx.MARKER.exists())
        self.assertFalse(self.has_guard)
        self.online.assert_called_once()

    def test_replacement_during_final_check(self):
        self.active_uuid='test'
        tx.MARKER.write_text(json.dumps(self.profiles))
        self.inspect.return_value=(42,'')
        with self.assertRaisesRegex(RuntimeError,'заменилась'):
            recovery.restore()
        self.assertTrue(self.has_guard)

    def test_truncated_profile_cannot_authorize_removal(self):
        del self.profiles['wifi0']['context']
        (self.root/'restore').write_text(json.dumps(self.profiles))
        with self.assertRaises(ValueError):
            recovery.restore()
        self.cmd.assert_not_called()

    def test_committed_no_timer_fallback(self):
        tx.switch(self.profiles,TEST_EP)
        recovery.restore((self.root/'token').read_text())
        self.cmd.assert_not_called()
        self.assertTrue(tx.MARKER.exists())
        recovery.restore()
        self.assertFalse(tx.MARKER.exists())

    def test_offline_keeps_recovery_journal(self):
        tx.switch(self.profiles,TEST_EP)
        self.online.side_effect = RuntimeError('offline')
        with self.assertRaisesRegex(RuntimeError,'offline'):
            recovery.restore()
        self.assertTrue((self.root/'restore').exists())
        self.online.side_effect = None
        recovery.restore()
        self.assertFalse((self.root/'restore').exists())

    def test_timer_and_retry(self):
        (self.root/'token').write_text(self.token)
        (self.root/'pending').write_text(json.dumps(self.profiles))
        recovery.restore('old')
        self.cmd.assert_not_called()
        self.routes.return_value = []
        with self.assertRaises(RuntimeError):
            recovery.restore(self.token)
        self.assertTrue((self.root/'pending').exists())
        self.routes.return_value = [('-4', {'dev': 'wifi0','dst':'default'})]
        recovery.restore()
        self.assertFalse((self.root/'restore').exists())

    def test_backup_cannot_be_read_by_service(self):
        self.run.side_effect = OSError('systemd')
        with self.assertRaises(OSError):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse((self.root/'pending').exists())
        self.cmd.assert_not_called()

    def test_changed_profile(self):
        recovery.record_filter(self.token,'prepared',TEST_EP)
        (self.root/'snapshot').write_text(json.dumps(self.profiles))
        with self.assertRaises(RuntimeError):
            recovery.check_backup()

    def test_unsupported_default(self):
        self.defaults.return_value = [('-6', {'dev': 'vpn', 'table': 123})]
        with self.assertRaises(ValueError):
            original_snapshot()

    def test_profile_changed_before_disconnect(self):
        self.active_uuid = 'test'
        self.run.side_effect = lambda *a, **k: 'other' if a[0]=='nmcli' else 'active'
        with self.assertRaisesRegex(ValueError, 'Active profile changed'):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(any('disconnect' in c.args for c in self.run.call_args_list))

        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))

    def test_partial_disconnect(self):
        profiles = dict(self.profiles, wifi1=self.uplink('wifi1','second','-6'))
        self.snapshot.return_value = profiles
        self.routes.return_value.append(('-6', {'dev':'wifi1','dst':'default'}))
        self.active_uuid = 'test'
        self.cmd.side_effect = lambda *a: 'second' if 'wifi1' in a else self.recovery_command(*a)
        with self.assertRaisesRegex(ValueError, 'Active profile changed'):
            tx.switch(profiles,TEST_EP)
        self.assertEqual(json.loads((self.root/'disconnecting').read_text()), ['wifi0'])
        self.assertFalse(any('wifi1' in c.args and 'up' in c.args for c in self.cmd.call_args_list))

    def test_late_route(self):
        self.defaults.side_effect = [[], [], [('-6', {'dev': 'wifi0','dst':'default'})]]
        with self.assertRaisesRegex(ValueError, 'during final probe'):
            tx.switch(self.profiles,TEST_EP)
        self.assertFalse(tx.MARKER.exists())

    def test_wrong_profile_after_recovery(self):
        (self.root/'restore').write_text(json.dumps(self.profiles))
        self.cmd.side_effect = lambda *a: '{"nftables":[]}' if a[0]=='nft' else 'wrong'
        with self.assertRaisesRegex(RuntimeError, 'Unexpected active profile'):
            recovery.restore()
        self.assertTrue((self.root/'restore').exists())

    def test_preserve_new_connection(self):
        (self.root/'pending').write_text(json.dumps(self.profiles))
        self.active_uuid = 'new-profile'
        with self.assertRaisesRegex(RuntimeError, 'left unchanged'):
            recovery.restore()
        self.assertEqual(self.active_uuid, 'new-profile')
        self.assertTrue(self.has_guard)
        self.assertFalse(any('up' in c.args for c in self.cmd.call_args_list))
        self.assertTrue((self.root/'restore').exists())

    def test_transient_nm_failure(self):
        (self.root/'pending').write_text(json.dumps(self.profiles))
        def flaky(*args):
            if 'up' in args and sum('up' in c.args for c in self.cmd.call_args_list) == 1:
                raise subprocess.TimeoutExpired('nmcli', 30)
            return self.recovery_command(*args)
        self.cmd.side_effect = flaky
        recovery.restore()
        self.assertEqual(self.active_uuid, 'test')
        self.assertFalse((self.root/'restore').exists())

    def test_interrupted_activation_rechecks_uuid(self):
        (self.root/'pending').write_text(json.dumps(self.profiles))
        def interrupted(*args):
            result = self.recovery_command(*args)
            if 'up' in args:
                raise subprocess.TimeoutExpired('nmcli', 30)
            return result
        self.cmd.side_effect = interrupted
        recovery.restore()
        self.assertEqual(sum('up' in c.args for c in self.cmd.call_args_list), 1)

    def test_guard_reappears(self):
        (self.root/'pending').write_text(json.dumps(self.profiles))
        with patch.object(recovery, 'guard_present', side_effect=[True, False, True]):
            with self.assertRaisesRegex(RuntimeError, 'returned'):
                recovery.restore()
        self.assertTrue((self.root/'restore').exists())

    def test_ambiguous_snapshot(self):
        for name in ('pending','restore'):
            (self.root/name).write_text(json.dumps(self.profiles))
        with self.assertRaises(ValueError):
            recovery.restore()
        self.cmd.assert_not_called()
        self.assertTrue((self.root/'pending').exists())

    def test_invalid_committed_journal(self):
        tx.MARKER.write_text(json.dumps(self.profiles))
        (self.root/'disconnecting').write_text('[]')
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            recovery.restore()
        self.cmd.assert_not_called()
        self.assertTrue(tx.MARKER.exists())

    def test_guard_persists(self):
        (self.root/'restore').write_text(json.dumps(self.profiles))
        with patch.object(recovery, 'guard_present', return_value=True):
            with self.assertRaisesRegex(RuntimeError, 'remains installed'):
                recovery.restore()
        self.assertTrue((self.root/'restore').exists())

    def test_policy_route_is_not_recovery(self):
        (self.root/'restore').write_text(json.dumps(self.profiles))
        self.routes.return_value = [('-4', {'dev':'wifi0', 'table': 123})]
        with self.assertRaisesRegex(RuntimeError, 'Неожиданный выход'):
            recovery.restore()
        self.assertTrue((self.root/'restore').exists())


class Uplinks(unittest.TestCase):
    def test_point_to_point(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            link = root/'arbitrary0'
            link.mkdir()
            (link/'flags').write_text('0x131')
            with self.assertRaisesRegex(ValueError, 'arbitrary0'):
                uplink.check_links(root)
            (link/'flags').write_text('0x130')
            uplink.check_links(root)

    def test_guest_tap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            link = root/'vnet0'
            link.mkdir()
            (link/'flags').write_text('0x1003')
            (link/'tun_flags').write_text('0x1002')
            with self.assertRaises(ValueError):
                uplink.check_links(root)
            (link/'master').symlink_to(root)
            with self.assertRaises(ValueError):
                uplink.check_links(root)
            (link/'master').unlink()
            bridge = root/'virbr-netvm'
            bridge.mkdir()
            (bridge/'flags').write_text('0x1')
            (link/'master').symlink_to(bridge)
            uplink.check_links(root)


class ExternalProbe(unittest.TestCase):
    route = dict(dev='virbr-netvm', prefsrc='10.137.0.2', dst=TEST_EP.ip)
    peer = f'200 10.137.0.2 {TEST_EP.ip} {TEST_EP.port}'

    def test_valid(self):
        with patch.object(tx, 'run', side_effect=[json.dumps([self.route]), 'ip=1.1.1.1\n'+self.peer]) as run:
            tx.probe(TEST_EP)
            args = run.call_args.args
            self.assertEqual(args[args.index('--interface')+1], 'virbr-netvm')
            self.assertEqual(args[args.index('--proxy')+1], 'socks5h://10.137.0.198:38506')

    def test_invalid_trace_or_endpoint(self):
        for body, peer in [('ip=invalid', self.peer), ('ip=10.0.0.1', self.peer),
                           ('ip=1.1.1.1\nip=1.1.1.1', self.peer),
                           ('ip=1.1.1.1', self.peer.replace('200', '302')),
                           ('ip=1.1.1.1', self.peer.replace(TEST_EP.ip, '1.1.1.1')),
                           ('ip=1.1.1.1', self.peer.replace(str(TEST_EP.port), '443'))]:
            with self.subTest(body=body, peer=peer), patch.object(tx, 'run', side_effect=[
                    json.dumps([self.route]), body+'\n'+peer]), self.assertRaises(ValueError):
                tx.probe(TEST_EP)

    def test_indirect_route(self):
        with patch.object(tx, 'run', return_value=json.dumps([dict(self.route, gateway='10.137.0.4')])) as run:
            with self.assertRaises(ValueError):
                tx.probe(TEST_EP)
            run.assert_called_once()
