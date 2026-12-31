"""Both additional Alpine links. All nft, ip, SSH, guestfish and device data are synthetic."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import BytesIO, StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, call, Mock
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_alpine_v2 as v2
import sys_net_disk as disk
import update_wifi as update
from test_parallel_alpine import BASE

OPEN, NET = 'sys-openbsd','sys-netbsd'
PEERS = {
    OPEN: dict(mac='52:54:00:ab:cd:ef',token='ab'*16),
    NET: dict(mac='52:54:00:fe:dc:ba',token='cd'*16),
}
DEV = {OPEN:'eth8', NET:'eth4'}
TOKEN = {name:peer['token'] for name,peer in PEERS.items()}


def fixture(peers,helpers):
    """Model nft's reverse insertion order, independent leases and persistent handles."""
    raw = BASE
    for name,phase in peers.items():
        helper = helpers[name]
        address = helper.ADDRESS
        if phase=='pending':
            address += ' timeout 20m expires 19m58s42ms'
        elements = 'elements = { '+address+' }' if phase!='expired' else ''
        offset = 40 if name==OPEN else 100
        for label in ('chain input {','chain postrouting {'):
            raw = raw.replace(label,f"""set nvp_{TOKEN[name]} {{ # handle {offset}
             type ipv4_addr
             flags timeout
             {elements}
        }}
        """+label)
        handle = offset+1
        for chain,entries in helper.rules(TOKEN[name],DEV[name]).items():
            first = helper.BASE[chain][0]
            inserted = ''.join(f'\n        {rule} # handle {n}' for n,rule in enumerate(entries,handle))
            raw = raw.replace(first,first+inserted)
            handle += len(entries)
    return raw


class Policies(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess,'Popen',side_effect=AssertionError('unexpected command')))
        self.helpers = {name:v2.engine(name) for name in PEERS}
        for name,helper in self.helpers.items():
            helper.link = Mock(return_value=helper.Link(DEV[name],int(DEV[name][3:]),PEERS[name]['mac'],
                                                       True,True,True))
            helper.inspect = self.inspect

    def inspect(self,raw,token,dev):
        return v2.inspect(raw,token,dev,PEERS,self.helpers)

    def state(self,name,phases):
        return self.inspect(fixture(phases,self.helpers),TOKEN[name],DEV[name])

    def test_independent_states_in_either_start_order(self):
        for selected,other in ((OPEN,NET),(NET,OPEN)):
            for lease in ('pending','expired','committed'):
                baseline = self.state(selected,{other:lease})
                self.assertEqual((baseline.phase,baseline.handles),('absent',()))
                for own in ('pending','expired','committed'):
                    isolated = self.state(selected,{selected:own})
                    for phases in ({selected:own,other:lease},{other:lease,selected:own}):
                        state = self.state(selected,phases)
                        self.assertEqual(state.phase,own)
                        self.assertEqual(state.baseline,baseline.baseline)
                        self.assertEqual(state.handles,isolated.handles)
                        self.helpers[other].link.assert_called_with(PEERS[other]['mac'])

    def test_start_commit_and_revoke_one_leave_other_unchanged(self):
        for selected,other in ((OPEN,NET),(NET,OPEN)):
            helper = self.helpers[selected]
            token,dev = TOKEN[selected],DEV[selected]
            for action,prior,target in (('enable',None,'pending'),('commit','pending','committed'),
                                        ('disable','pending',None),('disable','committed',None),
                                        ('disable','expired',None)):
                def raw(phase):
                    states = {other:'committed'}
                    if phase:
                        states[selected] = phase
                    return fixture(states,self.helpers)
                with patch.object(helper,'nft',side_effect=[raw(prior),'',raw(prior),'',raw(target)]) as nft:
                    self.assertEqual(helper.transaction(action,token,dev),target or 'absent')
                    batch = nft.call_args_list[3].kwargs['data']
                    self.assertEqual(batch,nft.call_args_list[1].kwargs['data'])
                    self.assertNotIn(TOKEN[other],batch)
                    self.assertNotIn(DEV[other],batch)
                    self.assertNotIn(self.helpers[other].ADDRESS,batch)
                    self.assertNotIn(self.helpers[other].LOCAL,batch)
                    if action=='disable':
                        isolated = self.state(selected,{selected:prior})
                        self.assertEqual(batch,helper.commands(action,token,isolated,dev))
                    else:
                        self.assertIn(helper.ADDRESS,batch)
                        self.assertIn(token,batch)

    def test_refuse_foreign_or_interleaved_rules_before_any_change(self):
        raw = fixture({OPEN:'committed',NET:'committed'},self.helpers)
        poisoned = (
            raw.replace('10.137.2.2','10.137.3.2',1),
            raw.replace(TOKEN[OPEN],'ba'*16),
            raw.replace('eth8','eth4',1),
            raw.replace('udp dport 53','udp dport 80'),
            raw.replace('10.137.3.1','10.137.2.1'),
            raw.replace('policy drop;','policy accept;',1),
            raw.replace('handle 101','handle 41',1),
            raw.replace('type ipv4_addr','type ipv6_addr',1),
            raw.replace('10.137.1.2','10.137.2.2',1),
        )
        helper = self.helpers[NET]
        for altered in poisoned:
            self.assertNotEqual(altered,raw)
            with patch.object(helper,'nft',return_value=altered) as nft, self.assertRaises(v2.base.Refused):
                helper.transaction('disable',TOKEN[NET],DEV[NET])
            nft.assert_called_once_with('-a','-y','list','ruleset')
        self.helpers[OPEN].link.return_value = self.helpers[NET].link.return_value
        with self.assertRaisesRegex(v2.base.Refused,'link'):
            self.inspect(raw,TOKEN[NET],DEV[NET])

    def test_no_unpinned_peer_in_single_netbsd_deployment(self):
        selected = {NET:PEERS[NET]}
        for states in ({},{NET:'committed'}):
            value = v2.inspect(fixture(states,self.helpers),TOKEN[NET],DEV[NET],selected,self.helpers)
            self.assertEqual(value.phase,states.get(NET,'absent'))
        with self.assertRaisesRegex(v2.base.Refused,'owner'):
            v2.inspect(fixture({OPEN:'committed'},self.helpers),TOKEN[NET],DEV[NET],selected,self.helpers)

    def test_verify_sibling_across_transaction(self):
        helper = self.helpers[NET]
        before = fixture({OPEN:'committed'},self.helpers)
        after = fixture({OPEN:'committed',NET:'pending'},self.helpers).replace('# handle 41','# handle 141')
        with patch.object(helper,'nft',side_effect=[before,'',before,'',after]), \
                self.assertRaisesRegex(v2.base.Refused,'changed'):
            helper.transaction('enable',TOKEN[NET],DEV[NET])

    def test_dispatch_requires_matching_pinned_token_and_mac(self):
        with patch.object(v2,'pins',return_value=PEERS),patch.object(v2,'engine',side_effect=self.helpers.get):
            for name in PEERS:
                self.helpers[name].apply = Mock(return_value='committed')
            for token,mac in ((TOKEN[OPEN],PEERS[NET]['mac']),(TOKEN[NET],PEERS[OPEN]['mac']),
                              ('00'*16,PEERS[NET]['mac'])):
                with self.assertRaisesRegex(v2.base.Refused,'owner'):
                    v2.dispatch('disable',token,mac,9)
            self.helpers[OPEN].apply.assert_not_called()
            self.helpers[NET].apply.assert_not_called()
            self.assertEqual(v2.dispatch('check',TOKEN[NET],PEERS[NET]['mac'],9),'committed')
            self.helpers[NET].apply.assert_called_once_with('check',TOKEN[NET],PEERS[NET]['mac'],9)
            self.helpers[OPEN].apply.assert_not_called()
            with self.assertRaisesRegex(v2.base.Refused,'mac'):
                self.helpers[NET].trusted(PEERS[OPEN]['mac'])
            self.helpers[NET].trusted(PEERS[NET]['mac'])
        self.assertEqual(v2.base.ADDRESS,'10.137.2.2')


class Registration(unittest.TestCase):
    def test_archive_reproducible_in_isolated_python_without_network(self):
        bundle = v2.source()
        self.assertEqual(bundle,v2.source())
        self.assertTrue(bundle.startswith(b'#!/usr/bin/python3 -I\n'))
        with zipfile.ZipFile(BytesIO(bundle)) as archive:
            self.assertEqual(archive.namelist(),['parallel_alpine.py','__main__.py'])
            self.assertEqual(archive.read('parallel_alpine.py'),Path(v2.base.__file__).read_bytes())
        with tempfile.TemporaryDirectory() as work:
            helper = Path(work)/'netvm-parallel'
            helper.write_bytes(bundle)
            # Entry rejects argv before any filesystem, lock, doas, ip or nft access.
            result = subprocess.run([sys.executable,'-I',helper,'unexpected'],capture_output=True,timeout=5)
            self.assertEqual(result.returncode,1)
            self.assertEqual(result.stderr,b'NETVM_PARALLEL_ERROR request\n')
            # Use zipimport in an isolated interpreter to exercise both namespaces
            # without entering the privileged handler or requiring any system files.
            check = """
import sys, runpy
from pathlib import Path
app = runpy.run_path(sys.argv[1],run_name='isolated_test')
for name in app['NETWORKS']:
    module = app['engine'](name)
    assert Path(module.__file__).parent==Path(sys.argv[1])
    print(name,module.ADDRESS)
"""
            result = subprocess.run([sys.executable,'-I','-c',check,helper],capture_output=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,b'sys-openbsd 10.137.2.2\nsys-netbsd 10.137.3.2\n')

    def test_client_pins_transport_and_only_displays_valid_netbsd_status(self):
        ssh = ['ssh','-F','/tmp/example','10.137.1.1']
        out = StringIO()
        with patch.object(subprocess,'run') as command,redirect_stdout(out):
            command.return_value = subprocess.CompletedProcess([],0,b'NETVM_PARALLEL_OK check committed\n',b'')
            with self.assertRaises(v2.base.Refused):
                v2.run(ssh[:-1]+['10.137.3.1'],'check',TOKEN[NET],PEERS[NET]['mac'])
            command.assert_not_called()
            self.assertEqual(v2.run(ssh,'check',TOKEN[NET],PEERS[NET]['mac']),'committed')
            self.assertEqual(command.call_args.args[0],ssh+['/usr/bin/doas -n /usr/local/sbin/netvm-parallel'])
            self.assertEqual(command.call_args.kwargs['input'],f"check {TOKEN[NET]} {PEERS[NET]['mac']}\n".encode())
            command.return_value = subprocess.CompletedProcess([],1,b'',b'NETVM_PARALLEL_ERROR route\n')
            with self.assertRaisesRegex(ValueError,'sys-netbsd'):
                v2.run(ssh,'check',TOKEN[NET],PEERS[NET]['mac'])
        self.assertIn('sys-netbsd',out.getvalue())
        self.assertNotIn(TOKEN[NET],out.getvalue())

    def test_reject_ambiguous_or_malformed_pins(self):
        for field in ('mac','token'):
            for value in (PEERS[OPEN][field],None,PEERS[NET][field]+'\n',1):
                bad = deepcopy(PEERS)
                bad[NET][field] = value
                with self.assertRaises(v2.base.Refused):
                    v2.pin_bytes(bad)
        for value in ({},{OPEN:PEERS[OPEN]},dict(PEERS,other=PEERS[NET]),{NET:dict(PEERS[NET],address='x')}):
            with self.assertRaises(v2.base.Refused):
                v2.pin_bytes(value)
        self.assertEqual(v2.pin_bytes(PEERS),v2.pin_bytes(dict(reversed(PEERS.items()))))

    def test_upgrade_v1_and_netbsd_only_without_downgrade_or_rebinding(self):
        old = {disk.PARALLEL_MAC:PEERS[OPEN]['mac'],disk.PARALLEL_SHA:'a'*64}
        both = dict(old,parallel_peers=PEERS,parallel_helper_sha256='b'*64)
        single = dict(both,parallel_mac=None,parallel_peers={NET:PEERS[NET]})
        for prior,new in (({},old),({},both),({},single),(old,both),(both,both),(single,both)):
            self.assertTrue(disk._changes_valid(prior,new))
        for prior,new in ((old,single),(both,single),(both,old),(single,old),
                          (old,dict(both,parallel_peers=None)),(old,dict(both,parallel_mac=None))):
            self.assertFalse(disk._changes_valid(prior,new))
        changed = deepcopy(both)
        changed[disk.PARALLEL_PEERS][NET]['token']='ab'*15+'dd'
        self.assertFalse(disk._changes_valid(both,changed))
        self.assertEqual(disk.parallel_info(dict(old,uuid='id')),dict(uuid='id',mac=old[disk.PARALLEL_MAC],sha256='a'*64))
        self.assertEqual(disk.parallel_info(dict(single,uuid='id')),
                         dict(uuid='id',mac=None,netbsd_mac=PEERS[NET]['mac'],sha256='b'*64))

    def test_pin_upgrade_on_copy_does_not_change_doas_or_wifi(self):
        record = {disk.PARALLEL_MAC:PEERS[OPEN]['mac'],disk.PARALLEL_SHA:'a'*64,disk.WIFI_SHA:'c'*64}
        bundle = v2.source()
        uploaded = {}
        def upload(path,mode,*args):
            self.assertEqual(path,candidate)
            self.assertEqual(mode,'--rw')
            for i,arg in enumerate(args):
                if arg=='upload':
                    uploaded[args[i+2]]=Path(args[i+1]).read_bytes()
        with tempfile.TemporaryDirectory() as tmp, patch.object(update,'guestfish',side_effect=upload), \
                patch.object(update,'check_files',return_value='wifi'),patch.object(disk,'journal_pending',return_value=False), \
                patch.object(disk,'check_doas',return_value=False):
            candidate = Path(tmp)/'candidate.tmp'
            update.install_copy(candidate,record,bundle,parallel=True,mac=PEERS[OPEN]['mac'],peers=PEERS)
        self.assertEqual(uploaded,{disk.PARALLEL_HELPER:bundle,disk.MAC_FILE:v2.pin_bytes(PEERS)})

    def test_all_prepared_profiles_must_have_verified_images(self):
        nodes = {}
        verify = self.enterContext(patch('parallel_image.verify_bundle'))
        for name in PEERS:
            gateway = Mock()
            gateway.node.segment = v2.NETWORKS[name]
            gateway.node.upstream = 'sys-net'
            gateway.PROFILE = Path('/synthetic')/name
            gateway.load.return_value = dict(uuid=name,token=TOKEN[name])
            gateway.mac.return_value = PEERS[name]['mac']
            nodes[name] = gateway
        self.enterContext(patch('parallel_profile.NODES',nodes))
        exists = self.enterContext(patch.object(update.os.path,'lexists',return_value=True))
        self.assertEqual(update._parallel_options(verify=True),dict(mac=PEERS[OPEN]['mac'],peers=PEERS))
        self.assertEqual(verify.call_args_list,[call(g.load.return_value) for g in nodes.values()])
        exists.side_effect=lambda path:path.name==NET
        self.assertEqual(update._parallel_options(),dict(mac=None,peers={NET:PEERS[NET]}))
        exists.side_effect=lambda path:path.name==OPEN
        self.assertEqual(update._parallel_options(),dict(mac=PEERS[OPEN]['mac']))
        nodes[OPEN].node.segment = '10.137.3.0/30'
        with self.assertRaisesRegex(ValueError,'не поддерживается'):
            update._parallel_options()
