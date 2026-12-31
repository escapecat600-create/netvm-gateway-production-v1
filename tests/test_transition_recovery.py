"""Simulated libvirt and nft lifecycle. No live kernel or network commands."""
from pathlib import Path
import fcntl
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import guard
import recovery as r
import topology
import transition as tx
import test_safety
from test_safety import TEST_EP

TOKEN = '9'*32
UPLINK = {'wifi0':dict(families=['-4']), 'other':dict(families=['-6'])}


def table(leased=None, expired=False):
    chain = r.guard_chain(TOKEN)
    items = [{'metainfo':{}},{'table':dict(name='netvm_guard',family='inet',handle=41)}]
    for family,dev in r.lease_devices(leased or {}).items():
        spec = dict(name='lease'+family[1:]+'_'+TOKEN, family='inet', table='netvm_guard',
                    type='ifname',flags=['timeout'])
        if not expired:
            spec['elem']=[{'elem': dict(val=dev,timeout=r.LEASE_SECONDS,expires=116)}]
        items.append({'set':spec})
    items.append({'chain':dict(name=chain,type='filter',hook='output',prio=-150,policy='drop')})
    oif={'meta':dict(key='oifname')}
    base = [[r.match(oif,'lo'),{'accept':None}],
            [r.match(oif,'virbr-netvm'),r.match(r.payload('ip','saddr'),'10.137.0.2'),
             r.match(r.payload('ip','daddr'),TEST_EP.ip),r.match(r.payload('tcp','dport'),TEST_EP.port),{'accept':None}]]
    for n,expr in enumerate(base+r.lease_rules(leased or {},TOKEN)[1]):
        items.append({'rule':dict(chain=chain,expr=expr,handle=n+10)})
    return json.dumps({'nftables':items})


class StagedStartup(unittest.TestCase):
    def test_running_guest_is_identified_before_starting_peer(self):
        def query(cmd,name):
            if cmd == 'domstate':
                return 'running' if name == 'sys-firewall' else 'shut off'
            return '<domain><name>sys-firewall</name><uuid>fw</uuid></domain>'
        with patch.object(topology,'virsh',side_effect=query),patch.object(topology,'check_members'):
            expected={'sys-firewall':'fw'}
            self.assertEqual(topology.live_members(expected=expected),expected)
            with self.assertRaisesRegex(ValueError,'UUID'):
                topology.live_members(expected={'sys-firewall':'changed'})
            with self.assertRaisesRegex(ValueError,'shut off'):
                topology.live_members(complete=True)


class Lease(unittest.TestCase):
    def setUp(self):
        self.command=self.enterContext(patch.object(r,'command'))
        self.batch=self.enterContext(patch.object(r,'batch'))
        self.enterContext(patch.object(r,'active_profile',side_effect=lambda dev: '' if dev=='wifi0' else 'active'))

    def test_partial_cleanup_even_on_interrupt(self):
        needed={'wifi0':UPLINK['wifi0']}
        self.command.side_effect=[table(needed),table(needed),table()]
        with self.assertRaises(KeyboardInterrupt):
            with r.lease_window(needed,TOKEN,TEST_EP,41,{('-4','wifi0')}):
                raise KeyboardInterrupt
        add,remove=(call.args[0] for call in self.batch.call_args_list)
        self.assertIn('meta nfproto ipv4 udp sport 68 udp dport 67',add)
        self.assertNotIn('ipv6',add)
        self.assertNotIn('other',add)
        self.assertIn('timeout 180s',add)
        self.assertIn('delete rule inet netvm_guard output_'+TOKEN+' handle 12',remove)
        self.assertIn('delete set inet netvm_guard lease4_'+TOKEN,remove)
        self.assertNotIn('delete table',remove)

    def test_recover_after_kill_and_expiry(self):
        self.command.side_effect=[table(UPLINK,expired=True),table()]
        self.assertEqual(r.strict_guard(UPLINK,TOKEN,TEST_EP,41),41)
        self.assertEqual(self.batch.call_args.args[0].count('delete rule'),8)
        self.assertEqual(self.batch.call_args.args[0].count('delete set'),2)

    def test_do_not_extend_foreign_or_infinite_set(self):
        raw=table(UPLINK)
        for bad in (raw.replace('wifi0','alien'),raw.replace('"timeout": 180','"timeout": 600'),
                    raw.replace('"ipv4"','"ipv6"'),raw.replace('"handle": 41','"handle": 42')):
            self.command.return_value=bad
            with self.assertRaises((ValueError,RuntimeError)):
                r.strict_guard(UPLINK,TOKEN,TEST_EP,41)
        self.batch.assert_not_called()

    def test_handle_bound_removal(self):
        self.command.return_value=table()
        r.delete_guard(TOKEN,TEST_EP,41)
        self.command.assert_called_with('nft','delete','table','inet','handle','41')
        self.command.reset_mock()
        with self.assertRaises(RuntimeError):
            r.delete_guard(TOKEN,TEST_EP,99)
        self.assertEqual(self.command.call_count,1)

    def test_filter_allows_exact_selected_peer(self):
        rules = guard.rules(TOKEN,TEST_EP)
        self.assertEqual(rules.count(' accept'),2)
        self.assertIn(f'ip daddr {TEST_EP.ip} tcp dport {TEST_EP.port} accept',rules)
        self.command.return_value=table()
        for ep in (TEST_EP._replace(ip='10.137.0.8'),TEST_EP._replace(port=TEST_EP.port+1)):
            with self.subTest(ep=ep),self.assertRaisesRegex(ValueError,'Wrong guard rules'):
                r.delete_guard(TOKEN,ep,41)
        self.assertFalse(any('delete' in c.args for c in self.command.call_args_list))

    def test_guard_rejects_malformed_and_reserved_peers(self):
        for ip in ('10.137.0.0','10.137.0.2','10.137.0.255','10.137.1.1','10.137.0.1 accept'):
            with self.subTest(ip=ip),self.assertRaises(ValueError):
                guard.rules(TOKEN,(ip,TEST_EP.port))
        for port in (0,1024,65536,'65535',True,1.5):
            with self.subTest(port=port),self.assertRaises(ValueError):
                guard.rules(TOKEN,(TEST_EP.ip,port))
        for ip,port in [('10.137.0.1',1025),('10.137.0.254',65535)]:
            self.assertIn(f'ip daddr {ip} tcp dport {port} accept',guard.rules(TOKEN,(ip,port)))

    def test_rehearsal_receives_the_checked_pair(self):
        with patch.object(guard,'run') as command:
            guard.rehearse(UPLINK,TOKEN,TEST_EP)
        self.assertEqual(json.loads(command.call_args.kwargs['data']),[UPLINK,list(TEST_EP)])

    def test_bad_table_list_cannot_retire_journal(self):
        guard_table = {'table':dict(family='inet',name='netvm_guard')}
        for rows in ({}, [{}], [{'metainfo':{}, **guard_table}], [guard_table,guard_table],
                     [{'table':dict(name='netvm_guard')}], [{'rule':{}}]):
            self.command.return_value = json.dumps({'nftables':rows})
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                r.confirm_development(None,{})
        self.assertFalse(r.has_guard('{"nftables":[{"metainfo":{}}]}'))
        self.assertTrue(r.has_guard(json.dumps({'nftables':[guard_table]})))
        self.batch.assert_not_called()

    def test_no_rehearsal_in_parent_namespace(self):
        with patch.object(guard.os,'readlink',return_value='net:[123]'),patch.object(guard,'run') as command:
            with self.assertRaises(ValueError):
                guard.private_test('net:[123]',TOKEN,UPLINK,TEST_EP)
            command.assert_not_called()

    def test_bounded_lock(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'lock'
            with path.open('w') as first,path.open('r') as second:
                fcntl.flock(first,fcntl.LOCK_SH)
                with self.assertRaisesRegex(RuntimeError,'занята'):
                    r.acquire(second,0)
                fcntl.flock(first,fcntl.LOCK_UN)
                r.acquire(second,0)


class LateFailure(unittest.TestCase):
    def simulate(self, fault):
        real_links=tx.links
        real_members=topology.check_members
        c=test_safety.Cutover()
        c.setUp()
        self.addCleanup(c.doCleanups)
        for bridge,taps in [('virbr-netvm',['fwlan']),('virbr-netwan',['net','fwwan'])]:
            path=c.root/bridge/'brif'
            path.mkdir(parents=True)
            for name in taps:
                (path/name).touch()

        def run(*args,**kw):
            if args[0]=='ip':
                addr=[{'family':'inet','local':'10.137.0.2','prefixlen':24}] if args[-1]=='virbr-netvm' else []
                return json.dumps([dict(flags=['UP'],addr_info=addr)])
            return 'test' if args[0]=='nmcli' else 'active'

        def nic(net,tap):
            src='netvm-'+net
            bridge='virbr-netvm' if net=='isolated' else 'virbr-netwan'
            return (f'<interface type="network"><model type="virtio"/><source network="{src}" '
                    f'bridge="{bridge}"/><target dev="{tap}"/></interface>')

        def virsh(cmd,name):
            late=c.probe.call_count==4
            if cmd=='domstate':
                return 'shut off' if late and name==fault else 'running'
            self.assertEqual(cmd,'dumpxml')
            uid='new' if late and fault=='uuid' and name=='sys-firewall' else name+'-id'
            nics=nic('wan','net') if name=='sys-net' else nic('isolated','fwlan')+nic('wan','fwwan')
            return f'<domain><name>{name}</name><uuid>{uid}</uuid><devices>{nics}</devices></domain>'

        def probe(ep):
            self.assertEqual(ep,TEST_EP)
            if c.probe.call_count==4:
                for tap in {'sys-net':['net'],'sys-firewall':['fwlan','fwwan'],'tap':['fwwan']}.get(fault,[]):
                    bridge='virbr-netvm' if tap=='fwlan' else 'virbr-netwan'
                    (c.root/bridge/'brif'/tap).unlink()
        c.links.side_effect=real_links
        c.probe.side_effect=probe
        c.run.side_effect=run
        with patch.object(topology,'virsh',side_effect=virsh), \
             patch.object(topology,'check_members',side_effect=lambda rows:real_members(rows,c.root)):
            if fault:
                with self.assertRaises(ValueError):
                    tx.switch(c.profiles,TEST_EP)
                self.assertFalse(tx.MARKER.exists())
                self.assertFalse(c.has_guard)
                c.online.assert_called_once()
            else:
                tx.switch(c.profiles,TEST_EP)
                self.assertTrue(tx.MARKER.exists())
                self.assertTrue(c.has_guard)
            self.assertEqual(c.probe.call_count,4)

    def test_both_guests_required(self):
        for fault in ('sys-net','sys-firewall','uuid','tap',None):
            with self.subTest(fault=fault):
                try:
                    self.simulate(fault)
                finally:
                    self.doCleanups()
