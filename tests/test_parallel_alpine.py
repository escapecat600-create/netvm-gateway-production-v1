"""No nft, network, guest, SSH or doas execution."""
from contextlib import redirect_stderr, redirect_stdout, nullcontext
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch, call, Mock
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_alpine as ap

TOKEN = 'bc' * 16
DEV = 'eth7'
MAC = '52:54:00:ab:cd:ef'
DOWN = ap.Link(DEV,7,MAC,False,False,False)
UP = ap.Link(DEV,7,MAC,True,True,True)
SSH = ['ssh','-F','/tmp/placeholder','10.137.1.1']
BASE = """table inet filter { # handle 1
    chain input { # handle 1
        type filter hook input priority 0; policy drop;
        iifname "lo" accept # handle 4
        iifname "eth0" ip saddr 10.137.1.2 ip protocol icmp accept # handle 5
        ct state established,related accept # handle 6
        iifname "eth0" ip saddr 10.137.1.2 tcp dport 22 accept # handle 7
        iifname "wlan0" udp sport 67 udp dport 68 accept # handle 8
    }
    chain forward { # handle 2
        type filter hook forward priority 0; policy drop;
        iifname "wlan0" oifname "eth0" ip daddr 10.137.1.2 ct state established,related accept # handle 9
        iifname "eth0" oifname "wlan0" ip saddr 10.137.1.2 ip daddr 0.0.0.0/0 accept # handle 10
        log prefix "[C2-BLOCKED] " drop # handle 11
    }
    chain output { # handle 3
        type filter hook output priority 0; policy accept;
    }
}
table ip nat { # handle 2
    chain postrouting { # handle 1
        type nat hook postrouting priority 100; policy accept;
        oifname "wlan0" ip saddr 10.137.1.2 masquerade # handle 2
    }
}
"""


def fixture(phase,token=TOKEN):
    if phase=='absent':
        return BASE
    value = {'committed':'10.137.2.2', 'pending':'10.137.2.2 timeout 20m expires 19m55s124ms',
             'expired':''}[phase]
    elements = 'elements = { '+value+' }' if value else ''
    result = BASE
    for i,chain in enumerate((ap.FORWARD,ap.POST)):
        name = 'chain input {' if not i else 'chain postrouting {'
        result = result.replace(name, f"""set nvp_{token} {{ # handle 20
            type ipv4_addr
            flags timeout
            {elements}
        }}
        """+name)
    for chain,offset in ((ap.FILTER+' input',31),(ap.FORWARD,21),(ap.FILTER+' output',41),(ap.POST,21)):
        line = ap.BASE[chain][0]
        extra = ''.join(f'\n        {rule} # handle {h}' for h,rule in enumerate(ap.rules(token,DEV)[chain],offset))
        result = result.replace(line,line+extra)
    return result


class Isolated(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected command')))


class Policy(Isolated):
    def test_existing_rules_and_lease_states(self):
        for phase in ('absent','pending','committed','expired'):
            with self.subTest(phase=phase):
                state = ap.inspect(fixture(phase),TOKEN,DEV)
                self.assertEqual(state.phase,phase)
                self.assertEqual(state.baseline,ap.inspect(BASE,TOKEN,DEV).baseline)
        self.assertEqual(ap.inspect(BASE.replace(' ip daddr 0.0.0.0/0','').replace('protocol icmp','protocol 1'),
                                    TOKEN,DEV),ap.inspect(BASE,TOKEN,DEV))

    def test_refuse_drift_unknown_rules_and_incomplete_dump(self):
        expected = fixture('pending')
        for original,changed in (
                ('policy drop','policy accept'),('priority 0','priority -10'),('ip protocol icmp','ip protocol udp'),
                ('10.137.1.2 tcp dport 22','10.137.2.2 tcp dport 22'),('tcp dport 22','tcp dport 23'),
                ('ip daddr 0.0.0.0/0','ip daddr 192.0.2.0/24'),('10.137.1.2 masquerade','10.137.2.2 masquerade'),
                ('# handle 7',''),('# handle 24','# handle 9'),
                ('timeout 20m','timeout 60m'),('expires 19m55s124ms','expires 1d'),
                ('10.137.2.2 timeout','10.137.1.4 timeout'),('type ipv4_addr','type ipv6_addr'),
                ('flags timeout','flags timeout,dynamic'),('9.9.9.9','8.8.8.8'),('tcp dport != 53','tcp dport 53'),
                ('ip daddr != 127.0.0.0/8','ip daddr != 127.0.0.0/16'),
                ('chain output {','chain extra {\n}\nchain output {'),
                ('# handle 4','# handle 4\naccept # handle 44')):
            with self.subTest(original=original,changed=changed), self.assertRaises(ap.Refused):
                ap.inspect(expected.replace(original,changed,1),TOKEN,DEV)
        for raw in ('',expected[:-3],expected+BASE,expected+'table inet foreign {\n}\n',fixture('committed','a'*32)):
            with self.assertRaises(ap.Refused):
                ap.inspect(raw,TOKEN,DEV)

    def test_only_three_outbound_flows_and_replies_for_second_gateway(self):
        entries = ap.rules(TOKEN,DEV)
        self.assertEqual(set(entries),set(ap.BASE))
        self.assertEqual(len(entries[ap.FORWARD]),8)
        self.assertEqual(len(entries[ap.POST]),3)
        self.assertEqual(entries[ap.FORWARD][2], 'iifname "wlan0" oifname "eth7" ip daddr @nvp_'+TOKEN+
                         ' ct state established,related accept')
        expected = {'0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
                    '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16',
                    '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4'}
        self.assertEqual(set(ap.NONPUBLIC),expected)
        pf = (Path(__file__).resolve().parents[1]/'ansible/roles/openbsd_socks/templates/pf.conf.j2').read_text()
        table, = [line for line in pf.splitlines() if line.startswith('table <netvm_nonpublic> const {')]
        self.assertEqual(set(table.partition('{')[2].strip(' }').split(', ')),expected)
        for chain,ending in ((ap.FORWARD,'accept'),(ap.POST,'masquerade')):
            start = ('iifname "eth7" ' if chain==ap.FORWARD else '')+'oifname "wlan0" ip saddr @nvp_'+TOKEN
            udp,dns,external = entries[chain][3:6] if chain==ap.FORWARD else entries[chain]
            self.assertEqual(udp,start+' ip daddr 9.9.9.9 udp dport 53 '+ending)
            self.assertEqual(dns,start+' ip daddr 9.9.9.9 tcp dport 53 '+ending)
            self.assertTrue(external.startswith(start+' ') and external.endswith('tcp dport != 53 '+ending))
            for network in expected:
                self.assertIn(' ip daddr != '+network+' ',external)

    def test_enable_and_commit_do_not_touch_unrelated_objects(self):
        enable = ap.commands('enable',TOKEN,ap.inspect(BASE,TOKEN,DEV),DEV)
        self.assertEqual(enable.count('create set '),2)
        self.assertEqual(enable.count('insert rule inet filter forward '),8)
        self.assertEqual(enable.count('insert rule ip nat postrouting '),3)
        self.assertEqual(enable.count('10.137.2.2 timeout 1200s'),2)
        commit = ap.commands('commit',TOKEN,ap.inspect(fixture('pending'),TOKEN,DEV),DEV)
        self.assertEqual(commit.count('delete element '),2)
        self.assertEqual(commit.count('add element '),2)
        self.assertNotIn('timeout',commit)
        for text in (enable,commit):
            for bad in ('flush','10.137.1.2','eth0','10.137.1.1','delete table','delete chain','route '):
                self.assertNotIn(bad,text)
            for line in text.splitlines():
                self.assertIn('nvp_'+TOKEN,line)

    def test_delete_handles_only_from_verified_rules_and_token(self):
        state = ap.inspect(fixture('committed'),TOKEN,DEV)
        expected = [f'delete rule inet filter input handle {i}' for i in (31,32)]
        expected += [f'delete rule inet filter forward handle {i}' for i in range(21,29)]
        expected += [f'delete rule inet filter output handle {i}' for i in (41,42)]
        expected += [f'delete rule ip nat postrouting handle {i}' for i in range(21,24)]
        expected += [f'delete set {table} nvp_{TOKEN}' for table in (ap.FILTER,ap.NAT)]
        self.assertEqual(ap.commands('disable',TOKEN,state,DEV).splitlines(),expected)
        with patch.object(ap,'nft',return_value=fixture('committed','0'*32)) as nft:
            with self.assertRaises(ap.Refused):
                ap.transaction('disable',TOKEN,DEV)
            nft.assert_called_once()

    def test_untrusted_parameters_never_reach_commands(self):
        for action,value in (('commit','a'*31),('foo',TOKEN),('enable','A'*32),('enable','a'*31+';'),
                             ('enable',TOKEN+'\n'),('enable',None),('',TOKEN),('commit',1)):
            with self.subTest(action=action,value=value), self.assertRaises(ap.Refused):
                ap.transaction(action,value,DEV)


class Transaction(Isolated):
    def test_atomic_batch_and_checked_actions(self):
        for action,initial,final in (('enable','absent','pending'),('commit','pending','committed'),
                                     ('disable','pending','absent'),('disable','committed','absent'),
                                     ('disable','expired','absent'),('enable','expired','pending')):
            with self.subTest(action=action,initial=initial):
                with patch.object(ap,'nft',side_effect=[fixture(initial),'',fixture(initial),'',fixture(final)]) as nft:
                    self.assertEqual(ap.transaction(action,TOKEN,DEV),final)
                    check,apply = nft.call_args_list[1],nft.call_args_list[3]
                    self.assertEqual(check.args,('-c','-f','-'))
                    self.assertEqual(apply.args,('-f','-'))
                    self.assertEqual(check.kwargs,apply.kwargs)
                    self.assertEqual(nft.call_count,5)
                    if initial=='expired' and action=='enable':
                        self.assertEqual(apply.kwargs['data'].count('timeout 1200s'),2)
                        self.assertNotIn('insert rule',apply.kwargs['data'])

    def test_preflight_syntax_check_does_not_change_runtime(self):
        with patch.object(ap,'nft',side_effect=[BASE,'',BASE]) as nft:
            self.assertEqual(ap.transaction('preflight',TOKEN,DEV),'absent')
            self.assertEqual(nft.call_count,3)
            self.assertEqual(nft.call_args_list[1].args,('-c','-f','-'))

    def test_noop_actions_and_expired_access_fail_closed(self):
        for action,status in (('disable','absent'),('enable','committed'),('enable','pending'),
                              ('check','committed'),('commit','committed'),('check','pending')):
            with self.subTest(action=action,status=status), patch.object(ap,'nft',return_value=fixture(status)) as nft:
                self.assertEqual(ap.transaction(action,TOKEN,DEV),status)
                nft.assert_called_once()
        for status in ('absent','expired'):
            for action in ('commit','check'):
                with patch.object(ap,'nft',return_value=fixture(status)) as nft, self.assertRaises(ap.Refused):
                    ap.transaction(action,TOKEN,DEV)

    def test_disallow_handle_change_before_or_during_transaction(self):
        pending = fixture('pending')
        replaced = pending.replace('# handle 24','# handle 84')
        with patch.object(ap,'nft',side_effect=[pending,'',replaced]) as nft:
            with self.assertRaises(ap.Refused):
                ap.transaction('disable',TOKEN,DEV)
            self.assertEqual(nft.call_count,3)
        with patch.object(ap,'nft',side_effect=[BASE,'',BASE,'',pending.replace('# handle 10','# handle 80')]):
            with self.assertRaises(ap.Refused):
                ap.transaction('enable',TOKEN,DEV)

    def test_nft_errors_do_not_echo_guest_data(self):
        failure = subprocess.CalledProcessError(1,'secret')
        with patch.object(subprocess,'run',side_effect=failure):
            with self.assertRaisesRegex(ap.Refused,'^nft$'):
                ap.transaction('preflight',TOKEN,DEV)

    def test_guest_calls_only_fixed_nft_binary_with_checked_stdin(self):
        response = subprocess.CompletedProcess([],0,BASE,'')
        with patch.object(subprocess,'run',return_value=response) as call:
            self.assertEqual(ap.transaction('preflight',TOKEN,DEV),'absent')
            self.assertEqual(call.call_count,3)
            for attempt in call.call_args_list:
                self.assertEqual(attempt.args[0][0],'/usr/sbin/nft')
                self.assertTrue(attempt.kwargs['check'] and attempt.kwargs['capture_output'])
            self.assertEqual(call.call_args_list[1].args[0][1:],['-c','-f','-'])
            self.assertEqual(call.call_args_list[1].kwargs['input'],ap.commands('enable',TOKEN,ap.inspect(BASE,TOKEN,DEV),DEV))


class Protocol(Isolated):
    def test_ssh_error_cannot_echo_token_or_raw_diagnostics(self):
        error = subprocess.TimeoutExpired('secret',50,stderr=b'bad data')
        with patch.object(subprocess,'run',side_effect=error):
            with self.assertRaises(ValueError) as caught:
                ap.run(SSH,'enable',TOKEN,MAC)
            for sensitive in ('secret','bad data',TOKEN,MAC):
                self.assertNotIn(sensitive,str(caught.exception))

    def test_missing_helper_never_invokes_privileged_command(self):
        with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'')) as call:
            with self.assertRaisesRegex(ValueError,'--prepare-parallel'):
                ap.run(SSH,'preflight',TOKEN,MAC)
            self.assertEqual(call.call_args.args[0],SSH+['test -x '+ap.HELPER])
            call.assert_called_once()

    def test_pinned_ssh_uses_fixed_command_and_stdin(self):
        responses = [subprocess.CompletedProcess([],0,b'',b''),
                     subprocess.CompletedProcess([],0,b'NETVM_PARALLEL_OK preflight absent\n',b'')]
        with patch.object(subprocess,'run',side_effect=responses) as call:
            self.assertEqual(ap.run(SSH,'preflight',TOKEN,MAC),'absent')
            self.assertEqual(call.call_args.args[0],SSH+['/usr/bin/doas -n '+ap.HELPER])
            self.assertEqual(call.call_args.kwargs['input'],f'preflight {TOKEN} {MAC}\n'.encode())

    def test_guest_output_cannot_announce_wrong_phase_or_inject_logs(self):
        for response in (b'NETVM_PARALLEL_OK commit expired\n',b'NETVM_PARALLEL_OK enable pending\n',
                         b'NETVM_PARALLEL_OK commit committed\nsecret\x1b[m'):
            with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],0,response,b'secret')):
                with self.assertRaises(ValueError) as error:
                    ap.run(SSH,'commit',TOKEN,MAC)
                self.assertNotIn('secret',str(error.exception))

    def test_guest_rejects_arguments_and_malformed_requests_before_any_privilege(self):
        for args,request in ((['helper','x'],b''),(['helper'],b'bad\n'),(['helper'],b'enable '+TOKEN.encode()+b'\nx')):
            err = io.StringIO()
            with (patch.object(sys,'argv',args),patch.object(sys,'stdin',SimpleNamespace(buffer=io.BytesIO(request))),
                  patch.object(ap.os,'geteuid',return_value=0),patch.object(ap.signal,'alarm'),redirect_stderr(err),
                  redirect_stdout(io.StringIO()),patch.object(ap,'apply') as execute):
                self.assertEqual(ap.main(),1)
                execute.assert_not_called()
            self.assertEqual(err.getvalue(),'NETVM_PARALLEL_ERROR request\n')


def state(phase):
    return ap.inspect(fixture(phase),TOKEN,DEV)


class LinkPolicy(Isolated):
    def test_expired_forward_lease_cannot_fall_through_to_baseline(self):
        deny = 'drop comment "nvp_'+TOKEN+'"'
        drops = [f'iifname "{DEV}" {deny}',f'oifname "{DEV}" {deny}']
        entries = ap.rules(TOKEN,DEV)[ap.FORWARD]
        self.assertEqual(entries[-2:],drops)
        self.assertTrue(all('@nvp_'+TOKEN in row for row in entries if row.endswith(' accept')))
        batch = ap.commands('enable',TOKEN,state('absent'),DEV)
        inserts = [row for row in batch.splitlines() if row.startswith('insert rule inet filter forward ')]
        self.assertEqual(inserts,['insert rule inet filter forward '+row for row in reversed(entries)])
        expired = fixture('expired')
        for rule in drops:
            with self.subTest(rule=rule),self.assertRaises(ap.Refused):
                ap.inspect(expired.replace(rule+' # handle 2',rule.replace('drop','accept')+' # handle 2'),TOKEN,DEV)

    def test_hotplug_waits_only_for_device_discovery(self):
        with patch.object(ap,'link',side_effect=[ap.Refused('hotplug'),DOWN]), patch.object(ap.time,'sleep') as sleep:
            self.assertEqual(ap.wait_link(MAC),DOWN)
            sleep.assert_called_once_with(0.25)
        with (patch.object(ap,'link',side_effect=ap.Refused('hotplug')),
              patch.object(ap.time,'monotonic',side_effect=[0,5,10]),
              patch.object(ap.time,'sleep') as sleep, self.assertRaisesRegex(ap.Refused,'hotplug')):
            ap.wait_link(MAC)
        sleep.assert_called_once_with(0.25)
        for error in ('mac','link','ipv6','ip'):
            with (patch.object(ap,'link',side_effect=ap.Refused(error)),patch.object(ap.time,'sleep') as sleep,
                  self.assertRaisesRegex(ap.Refused,error)):
                ap.wait_link(MAC)
            sleep.assert_not_called()

    def test_alpine_iproute2_path_and_read_only_queries(self):
        result = subprocess.CompletedProcess([],0,b'[]',b'')
        with patch.object(subprocess,'run',return_value=result) as run:
            self.assertEqual(ap.ip('-j','address','show'),[])
            self.assertEqual(run.call_args.args[0],['/sbin/ip','-j','address','show'])
            self.assertTrue(run.call_args.kwargs['check'])

    def test_isolation_precedes_any_established_exception(self):
        rows = ap.rules(TOKEN,DEV)
        for hook,cond in (('input','iifname'),('output','oifname')):
            inbound = rows['inet filter '+hook]
            self.assertTrue(all('drop comment "nvp_'+TOKEN+'"' in rule for rule in inbound))
            self.assertTrue(inbound[0].startswith(cond+' "eth7" drop'))
            self.assertIn('10.137.2.1',inbound[1])
        self.assertIn('iifname "eth7" oifname != "wlan0" drop',rows[ap.FORWARD][0])
        self.assertIn('oifname "eth7" iifname != "wlan0" drop',rows[ap.FORWARD][1])
        self.assertLess(fixture('pending').index('iifname "eth7" drop'),fixture('pending').index('ct state'))
        for dev in ('eth0','lo','wlan0','eth7" drop','../any','eth07','eth7:1'):
            with self.subTest(dev=dev), self.assertRaises(ap.Refused):
                ap.rules(TOKEN,dev)

    def test_trust_only_the_root_owned_offline_record(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as work:
            pin = Path(work)/'pin'
            pin.write_text(MAC+'\n')
            attrs = SimpleNamespace(st_mode=0o100600,st_uid=0,st_gid=0,st_nlink=1)
            with patch.object(ap,'PIN',pin), patch.object(ap.os,'fstat',return_value=attrs):
                ap.trusted(MAC)
                for other in (MAC.upper(),'52:54:00:11:22:33','foo'):
                    with self.assertRaises(ap.Refused):
                        ap.trusted(other)
                for attr,bad in (('st_uid',1),('st_gid',1),('st_nlink',2),('st_mode',0o100644)):
                    with patch.object(attrs,attr,bad), self.assertRaises(ap.Refused):
                        ap.trusted(MAC)
                pin.rename(pin.with_suffix('.other'))
                pin.symlink_to(pin.with_suffix('.other'))
                with self.assertRaises(ap.Refused):
                    ap.trusted(MAC)

    def test_link_must_be_unique_not_primary_and_not_foreign(self):
        primary = dict(ifname='eth0',address='52:54:00:44:55:66',flags=['UP'],
                       addr_info=[dict(local='10.137.1.1',prefixlen=24)])
        device = dict(ifname=DEV,address=MAC,ifindex=7,link_type='ether',flags=['BROADCAST'],addr_info=[])
        with (patch.object(ap,'trusted') as trust,patch.object(ap,'ip') as ip,
              patch.object(ap,'hardware',return_value=False)):
            ip.return_value = [primary,device]
            self.assertEqual(ap.link(MAC),DOWN)
            trust.assert_called_once_with(MAC)
            for rows in ([device],[primary],[primary,device,device],
                         [primary,dict(device,ifname='eth0')],[primary,dict(device,ifname='wlan0')],
                         [primary,dict(device,master='bridge')],[primary,dict(device,link_index=1)],
                         [primary,dict(device,addr_info=[dict(family='inet6')])],
                         [primary,dict(device,flags=['BROADCAST','UP'])]):
                ip.return_value = rows
                with self.assertRaises(ap.Refused):
                    ap.link(MAC)
            address = dict(family='inet',local='10.137.2.1',prefixlen=30,label='eth7:nvp',scope='global')
            ip.return_value = [primary,dict(device,flags=['BROADCAST','UP'],addr_info=[address])]
            with self.assertRaises(ap.Refused):
                ap.link(MAC)
            with patch.object(ap,'hardware',return_value=True):
                self.assertEqual(ap.link(MAC),UP)
                address['label'] = 'eth7'
                with self.assertRaises(ap.Refused):
                    ap.link(MAC)

    def test_foreign_routes_never_changed_or_adopted(self):
        for route in (dict(dst='default',dev=DEV),dict(dst='10.137.0.0/16',dev='wlan0'),
                      dict(dst='10.137.2.2',dev='eth0'),dict(dst='10.137.2.0/30',dev=DEV,protocol='static')):
            with patch.object(ap,'ip',return_value=[route]), self.assertRaises(ap.Refused):
                ap.routes(UP)
        with patch.object(ap,'ip',side_effect=[[],[dict(dev=DEV,dst='default')]]), self.assertRaises(ap.Refused):
            ap.routes(DOWN)
        with patch.object(ap,'ip',return_value=[]), self.assertRaises(ap.Refused):
            ap.routes(UP)
        with patch.object(ap,'ip',side_effect=[
                [dict(dst='default',dev='wlan0'),
                 dict(dev=DEV,dst='10.137.2.0/30',protocol='kernel',prefsrc='10.137.2.1')],[]]) as ip:
            ap.routes(UP)
            self.assertEqual(ip.call_args_list,[call('-j','-4','route','show','table','all'),
                                                call('-j','-6','route','show','table','all')])

    def test_order_disable_ipv6_then_address_then_link_up(self):
        calls = Mock()
        off = DOWN._replace(ipv6_off=True)
        with (patch.object(ap,'same',side_effect=[DOWN,off,off._replace(configured=True),UP]),
              patch.object(ap,'ip',calls.ip),patch.object(ap,'ipv6_path',return_value=calls.node)):
            ap.bring_up(DOWN)
        self.assertEqual(calls.mock_calls,[call.node.write_text('1\n'),
                         call.ip('-4','address','add','10.137.2.1/30','dev',DEV,'label','eth7:nvp'),
                         call.ip('link','set','dev',DEV,'up')])
        with (patch.object(ap,'same',return_value=DOWN),patch.object(ap,'ipv6_path'),
              patch.object(ap,'ip') as ip,self.assertRaises(ap.Refused)):
            ap.bring_up(DOWN)
        ip.assert_not_called()

    def test_replaced_device_aborts_before_link_mutation(self):
        with patch.object(ap,'link',return_value=DOWN._replace(index=99)), patch.object(ap,'ip') as ip:
            with self.assertRaises(ap.Refused):
                ap.bring_up(DOWN)
            ip.assert_not_called()

    def test_disable_keeps_filter_until_link_is_down_and_address_removed(self):
        calls = Mock()
        saved = state('committed')
        with (patch.object(ap,'current',return_value=saved),patch.object(ap,'transaction',calls.nft),
              patch.object(ap,'same',side_effect=[UP,UP._replace(up=False),DOWN]),
              patch.object(ap,'ip',calls.ip)):
            ap.revoke(TOKEN,UP,saved)
            self.assertEqual(calls.mock_calls,[call.ip('link','set','dev',DEV,'down'),
                             call.ip('-4','address','del','10.137.2.1/30','dev',DEV),
                             call.nft('disable',TOKEN,DEV,saved)])

    def test_disable_after_filter_restart_cleans_only_verified_link(self):
        for before in (UP,UP._replace(up=False)):
            checks = [before,before._replace(up=False),DOWN] if before.up else [before,DOWN]
            with (self.subTest(before=before),patch.object(ap,'link',return_value=before),
                  patch.object(ap,'same',side_effect=checks),patch.object(ap,'routes') as routes,
                  patch.object(ap,'ip') as ip,patch.object(ap,'nft',return_value=BASE) as nft):
                self.assertEqual(ap.apply('disable',TOKEN,MAC,3),'absent')
                routes.assert_called_once_with(before)
                expected = [call('link','set','dev',DEV,'down')] if before.up else []
                self.assertEqual(ip.call_args_list,expected+[call('-4','address','del','10.137.2.1/30','dev',DEV)])
                self.assertEqual(nft.call_args_list,3*[call('-a','-y','list','ruleset')])

    def test_disable_after_filter_restart_refuses_drift_before_link_change(self):
        with patch.object(ap,'link',return_value=UP),patch.object(ap,'ip') as ip:
            for other in (BASE.replace('policy drop','policy accept'),BASE.replace('handle 7','handle 70'),
                          fixture('expired','0'*32)):
                with patch.object(ap,'nft',side_effect=[BASE,other]),self.assertRaises(ap.Refused):
                    ap.apply('disable',TOKEN,MAC,3)
            with (patch.object(ap,'nft',return_value=BASE),patch.object(ap,'routes',side_effect=ap.Refused('route')),
                  self.assertRaisesRegex(ap.Refused,'route')):
                ap.apply('disable',TOKEN,MAC,3)
            ip.assert_not_called()

    def test_enable_filter_then_timer_then_link_with_rollback(self):
        before,active = state('absent'),state('pending')
        calls = Mock()
        calls.nft.return_value = 'pending'
        calls.up.side_effect = ap.Refused('link')
        with (patch.object(ap,'link',return_value=DOWN),patch.object(ap,'routes'),
              patch.object(ap,'current',side_effect=[before,active]),patch.object(ap,'arm',calls.arm),
              patch.object(ap,'bring_up',calls.up),patch.object(ap,'transaction',calls.nft),
              patch.object(ap,'revoke',calls.undo),self.assertRaises(ap.Refused)):
            ap.apply('enable',TOKEN,MAC,3)
        self.assertEqual(calls.mock_calls,[call.nft('enable',TOKEN,DEV,before),call.arm(TOKEN,DOWN,active,3),
                                           call.up(DOWN),call.undo(TOKEN,DOWN,active)])

    def test_rollback_worker_never_revokes_committed_or_replaced_state(self):
        active = state('pending')
        for phase in ('committed','absent','expired'):
            after = state(phase)
            with (patch.object(ap,'locked',return_value=nullcontext()),patch.object(ap.time,'sleep'),
                  patch.object(ap,'current',return_value=after),patch.object(ap,'revoke') as undo):
                ap.watch(TOKEN,DOWN,active)
                if phase=='expired':
                    undo.assert_called_once_with(TOKEN,DOWN,after)
                else:
                    undo.assert_not_called()

    def test_preflight_is_read_only_and_refuses_unrecognized_live_link(self):
        with (patch.object(ap,'current',return_value=state('absent')),patch.object(ap,'link',return_value=DOWN) as link,
              patch.object(ap,'routes'),patch.object(ap,'nft',return_value=BASE) as nft,
              patch.object(ap,'arm') as arm,patch.object(ap,'bring_up') as up,patch.object(ap,'ip') as ip):
            self.assertEqual(ap.apply('preflight',TOKEN,MAC,3),'absent')
            self.assertEqual(nft.call_args_list[0].args,('-c','-f','-'))
            link.return_value = UP
            with self.assertRaises(ap.Refused):
                ap.apply('enable',TOKEN,MAC,3)
            arm.assert_not_called()
            up.assert_not_called()
            ip.assert_not_called()
