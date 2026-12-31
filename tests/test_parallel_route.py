"""Control flow under partial failure. All live interfaces replaced by stubs."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import json
import hashlib
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import parallel_route as route
from parallel_profile import OPENBSD as p
import parallel_image
import endpoint


class Records(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root/'infra').mkdir()
        (root/'infra/terraform.tfstate').touch()
        folder = root/'parallel'
        self.enterContext(patch.multiple(p,ROOT=root,DIRECTORY=folder,PROFILE=folder/'profile.json',
                                        BINDING=folder/'disk.json',BUNDLE=folder/'image'))
        self.primary = endpoint.Endpoint('10.137.0.17',3022)
        self.enterContext(patch.object(endpoint,'deployed',return_value=self.primary))
        self.pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'A'*43

    def test_select_once_and_refuse_changes(self):
        with patch.object(endpoint,'generate',side_effect=[
                self.primary, endpoint.Endpoint('10.137.0.21',3022),endpoint.Endpoint('10.137.0.22',61000)]):
            profile = p.select(self.pub)
        self.assertEqual(p.select(self.pub),profile)
        self.assertEqual(p.pair(profile).uri,'socks5h://10.137.0.22:61000')
        self.assertEqual(p.PROFILE.stat().st_mode & 0o777,0o600)
        for kwargs in (dict(ip=self.primary.ip),dict(port=self.primary.port),dict(port=5555)):
            with self.assertRaises(ValueError):
                p.select(self.pub,**kwargs)
        with self.assertRaises(ValueError):
            p.select(self.pub.replace('A','B'))
        p.PROFILE.chmod(0o644)
        with self.assertRaises(ValueError):
            p.load()

    def test_no_collision_or_port_downgrade(self):
        for kwargs in (dict(ip=self.primary.ip),dict(port=self.primary.port),dict(ip='10.137.0.2'),
                       dict(port=1024),dict(port=65536),dict(ip=p.WAN)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                p.select(self.pub,**kwargs)
            self.assertFalse(p.PROFILE.exists())

    def test_reject_backing_external_or_encrypted_storage(self):
        good = {'virtual-size':8*1024**3}
        parallel_image.validate_info(good)
        for bad in ({'virtual-size':123},{'encrypted':True},{'backing-filename':'base'},
                    {'snapshots':[{}]},{'format-specific':{'data':{'data-file':'volume'}}}):
            with self.assertRaises(ValueError):
                parallel_image.validate_info({**good,**bad})

    def test_blind_host_rejects_extra_bridge_before_preflight(self):
        with patch.object(route.os.path,'lexists',return_value=True), patch.object(route.transition,'verify') as check:
            with self.assertRaisesRegex(ValueError,'parallel stop'):
                route.transition.prepare({},self.primary)
            check.assert_not_called()

    def test_manifest_cannot_enable_host_ip_on_the_secondary_network(self):
        manifest = (Path(__file__).resolve().parents[1]/'PROJECT_MANIFEST.yaml').read_text()
        local = p.ROOT/'PROJECT_MANIFEST.yaml'
        with patch.object(p,'PROFILE',p.ROOT/'.netvm-parallel/profile.json'):
            local.write_text(manifest)
            p.check_manifest()
            local.write_text(manifest.replace('host_ip: false','host_ip: true'))
            with self.assertRaises(ValueError):
                p.check_manifest()


class BootChecks(unittest.TestCase):
    def test_explicit_openbsd_boot_only(self):
        self.assertTrue(route.options(['start','--node','sys-openbsd','--trace-boot']).trace_boot)
        self.assertFalse(route.options(['start']).trace_boot)
        for args in (['start','--node','sys-netbsd'],['stop'],['configure'],['status'],['uri']):
            with self.subTest(args=args),redirect_stderr(StringIO()),self.assertRaises(SystemExit):
                route.options([*args,'--trace-boot'])

    def test_console_never_logs_raw_bytes_or_forces_an_existing_session(self):
        output = StringIO()
        uid = str(uuid4())
        with patch.object(route.parallel_boot.subprocess,'Popen') as spawn,redirect_stdout(output):
            spawn.return_value.poll.return_value=None
            with self.assertRaises(route.guest.NotReady),route.parallel_boot.watch(uid) as observe:
                args = spawn.call_args.args[0]
                self.assertEqual(args,['sudo','-n','virsh','-c','qemu:///system','console',uid,'--safe'])
                fd = spawn.call_args.kwargs['stdout']
                self.assertEqual(fd,spawn.call_args.kwargs['stdin'])
                self.assertTrue(os.isatty(fd))
                os.write(fd,b'private text\x1b[2JUNEXPECTED INCON')
                observe()
                os.write(fd,b'SISTENCY; RUN fsck\r\nrun fsck\n')
                self.assertFalse(observe())
                os.write(fd,b'Enter pathname of shell or RETURN for sh:')
                self.assertTrue(observe())
                raise route.guest.NotReady('no arp')
            spawn.return_value.terminate.assert_called_once()
            spawn.return_value.wait.assert_called_once()
        self.assertNotIn('private',output.getvalue())
        self.assertNotIn('\x1b',output.getvalue())
        self.assertIn('несогласованность',output.getvalue())
        self.assertEqual(output.getvalue().count('fsck'),1)

    def test_confirmed_maintenance_prompt_stops_waiting_for_arp(self):
        profile=dict(ip='10.137.0.121',port=11024,uuid=str(uuid4()))
        with patch.object(route.guest,'probe',side_effect=route.guest.NotReady('ARP')), \
                patch.object(route.time,'sleep') as sleep,self.assertRaisesRegex(ValueError,'FFS'):
            route.wait_key(profile,True,None,lambda:True)
        sleep.assert_not_called()

    def test_wait_distinguishes_arp_from_ssh_and_keeps_timeout(self):
        profile=dict(ip='10.137.0.121',port=11024,uuid=str(uuid4()))
        readings = [(3,1,7,5,0),(3,1,10,5,0),(3,1,15,7,1)]
        with patch.object(route,'tap_stats',side_effect=readings),patch.object(route.time,'sleep'), \
                patch.object(route.time,'monotonic',side_effect=[0,5,181]),redirect_stdout(StringIO()) as out, \
                patch.object(route.guest,'probe',side_effect=[route.guest.NotReady('ARP'),route.guest.NotReady('SSH')]):
            with self.assertRaisesRegex(route.guest.NotReady,'SSH'):
                route.wait_key(profile,True,'vnet4',None)
        self.assertIn('к ВМ=3 от ВМ=0 tx_dropped=0',out.getvalue())
        self.assertIn('к ВМ=8 от ВМ=2 tx_dropped=1',out.getvalue())
        self.assertIn('sys-openbsd. ARP',out.getvalue())


class BridgeZone(unittest.TestCase):
    def test_stats_use_the_selected_lan_tap_only(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(route.runtime,'SYS_NET',root))
        nic = root/'vnet3'
        (nic/'statistics').mkdir(parents=True)
        (nic/'brport').mkdir()
        (root/route.lan.BRIDGE).mkdir()
        (nic/'master').symlink_to(root/route.lan.BRIDGE)
        for field,value in [('brport/state',3),('brport/broadcast_flood',1),('statistics/tx_packets',2),
                            ('statistics/rx_packets',4),('statistics/tx_dropped',0)]:
            (nic/field).write_text(f'{value}\n')
        self.assertEqual(route.tap_stats('vnet3'),(3,1,2,4,0))
        (nic/'master').unlink()
        (nic/'master').symlink_to(root)
        with self.assertRaisesRegex(ValueError,'мост'):
            route.tap_stats('vnet3')

    def test_both_wan_bridges_use_sudo_and_propagate_zone_failure(self):
        for node in route.profiles.NODES.values():
            profile = dict(node.metadata(),uuid=str(uuid4()))
            row = dict(address=node.mac(profile['uuid'],'bridge'),flags=['UP'],addr_info=[])
            query = ('sudo','firewall-cmd','--zone=drop','--query-interface='+node.BRIDGE)
            for result in ('yes',subprocess.CalledProcessError(1,query),subprocess.CalledProcessError(254,query)):
                with self.subTest(node=node.NAME,result=result),patch.object(route.runtime,'check_link'), \
                        patch.object(route.lan,'run',side_effect=[json.dumps([row]),result]) as run:
                    if result=='yes':
                        route.check_link(profile)
                    else:
                        with self.assertRaises(subprocess.CalledProcessError):
                            route.check_link(profile)
                    self.assertEqual(run.call_count,2)
                    run.assert_called_with(*query)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.profile = dict(ip='10.137.0.121',port=11024,uuid=str(uuid4()),token='1'*32,primary='primary')
        self.peers = dict(net_uuid=str(uuid4()),primary_uuid=str(uuid4()),wan_peer=p.mac(self.profile['uuid'],'alpine'))
        self.binding = dict(self.peers,inode='12',receipt='b'*64)
        self.events = []
        self.failure = None
        self.enterContext(patch.object(p,'CONFIGURED',self.tmp/'configured.json'))
        self.enterContext(patch.object(p,'load',return_value=self.profile))
        self.enterContext(patch.object(p,'binding',return_value=self.binding))
        self.enterContext(patch.object(route.disk,'machine',return_value=self.peers))
        self.enterContext(patch.object(route.disk,'provision',return_value=self.binding))
        self.enterContext(patch.object(route.disk,'verify',return_value=self.binding))
        self.enterContext(patch.object(route.parallel_service.socks_blocklist,'load',return_value=[]))
        self.enterContext(patch.object(route.runtime,'linked',return_value=False))
        self.attached = self.enterContext(patch.object(route.runtime,'attached',side_effect=lambda *a:'attach' in self.events))
        for module,names in ((route.runtime,['ensure_link','attach','create','shutdown','detach','remove_link','verify_filters']),
                             (route,['check_free','check_link','snapshot','gateway_ssh','routes_ok','primary_check']),
                             (route.access,['playbook']),(route.transition,['probe']),
                             (route.parallel_service.gateway_service,['prepare_source','verify_dns'])):
            for name in names:
                self.enterContext(patch.object(module,name,side_effect=self.step(name)))
        self.enterContext(patch.object(route.alpine,'run',side_effect=self.policy))
        self.committed = False

    def step(self,name):
        def run(*a,**kw):
            self.events.append(name)
            if self.failure==name:
                raise ValueError(name)
            if name=='playbook':
                self.assertEqual(kw['parallel_id'],self.profile['uuid'])
                self.assertIsNone(a[1])
                self.assertEqual(a[4],p.pair(self.profile))
        return run

    def policy(self,ssh,command,token,mac):
        self.assertEqual((token,mac),(self.profile['token'],self.peers['wan_peer']))
        self.step(command)()
        if command=='commit':
            self.committed = True
        if command in ('preflight','disable'):
            return 'absent'
        return 'committed' if self.committed else 'pending'

    def launch(self,action='start',running=False):
        route.launch(action,self.tmp,self.profile,self.peers,[],{},running=running)

    def netbsd(self):
        import netbsd_service
        import parallel_alpine_v2
        node = route.profiles.NETBSD
        self.profile.update(node.metadata())
        self.enterContext(patch.object(node,'CONFIGURED',self.tmp/'netbsd.json'))
        self.enterContext(patch.object(node,'load',return_value=self.profile))
        self.enterContext(patch.object(node,'binding',return_value=self.binding))
        ids = {node.NAME:self.profile['uuid'],'sys-net':self.peers['net_uuid'],
               'sys-firewall':self.peers['primary_uuid']}
        self.enterContext(patch.object(route.access,'identity',side_effect=ids.__getitem__))
        self.enterContext(patch.object(parallel_alpine_v2,'run',side_effect=self.policy))
        self.enterContext(patch.object(netbsd_service,'prepare_source',return_value='source'))
        configure = self.enterContext(patch.object(netbsd_service,'configure',side_effect=self.step('netbsd')))
        return node,configure

    def test_netbsd_launch_verify_and_configure_are_node_specific(self):
        node,configure = self.netbsd()
        self.launch()
        configure.assert_called_once_with(self.tmp/'gateway.conf',self.profile,'source',node=node.node)
        self.assertTrue(node.CONFIGURED.exists())
        self.assertFalse(p.CONFIGURED.exists())
        self.assertLess(self.events.index('netbsd'),self.events.index('commit'))
        self.launch('status',running=True)
        self.assertEqual(configure.call_count,1)
        self.launch('configure',running=True)
        self.assertEqual(configure.call_count,2)
        self.assertNotIn('playbook',self.events)

    def test_netbsd_failure_only_releases_its_own_route(self):
        node,_ = self.netbsd()
        self.failure = 'netbsd'
        p.CONFIGURED.write_text('other')
        with patch.object(route.runtime,'shutdown',wraps=route.runtime.shutdown) as shutdown:
            with self.assertRaisesRegex(ValueError,'netbsd'):
                self.launch()
            shutdown.assert_called_once_with(self.profile)
        self.assertEqual(self.events[-4:],['shutdown','disable','detach','remove_link'])
        self.assertFalse(node.CONFIGURED.exists())
        self.assertEqual(p.CONFIGURED.read_text(),'other')
        self.assertNotIn('commit',self.events)

    def test_commit_only_after_both_verified_and_retry_never_reconfigures(self):
        self.launch()
        for first,last in (('snapshot','ensure_link'),('preflight','create'),('gateway_ssh','enable'),
                           ('playbook','probe'),('probe','commit'),('primary_check','commit')):
            self.assertLess(self.events.index(first),self.events.index(last))
        self.assertEqual(route.firewall_os._read(p.CONFIGURED)[0],self.binding)
        self.events = ['attach']
        self.launch(running=True)
        self.assertNotIn('playbook',self.events)
        self.assertNotIn('enable',self.events)
        self.assertNotIn('commit',self.events)
        self.assertIn('probe',self.events)

    def test_refusal_before_enable_leaves_no_route(self):
        self.failure = 'gateway_ssh'
        with self.assertRaisesRegex(ValueError,self.failure):
            self.launch()
        self.assertNotIn('enable',self.events)
        self.assertNotIn('disable',self.events)
        self.assertEqual(self.events[-3:],['shutdown','detach','remove_link'])

    def test_openbsd_cold_restart_retries_only_the_same_proxy_before_commit(self):
        self.launch()
        self.events = []
        self.committed = False
        ssh = ['ssh','-F','gateway.conf',self.profile['ip']]
        ep = p.pair(self.profile)
        def probe(target):
            self.assertEqual(target,ep)
            self.events.append('probe')
            self.assertFalse(self.committed)
            if self.events.count('probe')==1:
                raise subprocess.CalledProcessError(97,('curl','--proxy',ep.uri))
        with (patch.object(route,'gateway_ssh',return_value=ssh),
              patch.object(route.transition,'probe',side_effect=probe),
              patch.object(route.access,'output',return_value='') as dns,
              patch.object(route.time,'sleep') as sleep):
            self.launch()
        self.assertEqual(self.events.count('probe'),2)
        self.assertLess(self.events.index('enable'),self.events.index('probe'))
        self.assertLess(self.events.index('primary_check'),self.events.index('commit'))
        self.assertTrue(self.committed)
        self.assertNotIn('shutdown',self.events)
        self.assertNotIn('playbook',self.events)
        sleep.assert_called_once()
        dns.assert_called_once()
        self.assertEqual(list(dns.call_args.args[:-1]),ssh)
        self.assertIn('@9.9.9.9 api.ipify.org A',dns.call_args.args[-1])

    def test_persistent_socks_failure_rolls_back_even_when_guest_dns_answers(self):
        self.launch()
        self.events = []
        self.committed = False
        failure = subprocess.CalledProcessError(97,('curl',))
        with (patch.object(route,'gateway_ssh',return_value=['ssh']),
              patch.object(route.transition,'probe',side_effect=failure) as probe,
              patch.object(route.access,'output',return_value='1.1.1.1') as dns,
              patch.object(route.time,'sleep'),
              self.assertRaises(subprocess.CalledProcessError)):
            self.launch()
        self.assertGreater(probe.call_count,1)
        self.assertLessEqual(probe.call_count,9)
        dns.assert_called_once()
        self.assertFalse(self.committed)
        self.assertEqual(self.events[-4:],['shutdown','disable','detach','remove_link'])

    def test_no_retry_for_route_or_https_failure_or_live_proxy(self):
        self.launch()
        for error,running in ((ValueError('route'),False),
                              (subprocess.CalledProcessError(97,('ip',)),False),
                              (subprocess.CalledProcessError(60,('curl',)),False),
                              (subprocess.CalledProcessError(97,('curl',)),True)):
            self.events = ['attach'] if running else []
            self.committed = running
            with (self.subTest(error=error,running=running),
                  patch.object(route.transition,'probe',side_effect=error) as probe,
                  patch.object(route.time,'sleep') as sleep,
                  self.assertRaises(type(error))):
                self.launch(running=running)
            probe.assert_called_once()
            sleep.assert_not_called()
            self.assertNotIn('commit',self.events)
            self.assertEqual('shutdown' in self.events,not running)

    def test_running_without_configuration_requires_explicit_recovery(self):
        self.launch()
        p.CONFIGURED.unlink()
        self.events = ['attach']
        for action in ('status','start'):
            with self.assertRaisesRegex(ValueError,'configure --node sys-openbsd'):
                self.launch(action,running=True)
        self.assertEqual(self.events,['attach'])
        self.launch('configure',running=True)
        self.assertTrue(p.CONFIGURED.exists())
        self.launch('status',running=True)
        self.assertEqual(self.events.count('playbook'),1)
        self.assertNotIn('shutdown',self.events)

    def test_mismatched_configuration_never_rewritten(self):
        p.CONFIGURED.write_text('{}')
        p.CONFIGURED.chmod(0o600)
        self.events = ['attach']
        with self.assertRaisesRegex(ValueError,'другому диску'):
            self.launch('configure',running=True)
        self.assertEqual(p.CONFIGURED.read_text(),'{}')
        self.assertEqual(self.events,['attach'])

    def test_failure_after_enabling_revokes_before_detach(self):
        for stage in ('enable','playbook','probe','primary_check','commit'):
            self.failure = stage
            self.events = []
            with self.subTest(stage=stage),self.assertRaisesRegex(ValueError,stage):
                self.launch()
            self.assertEqual(self.events[-4:],['shutdown','disable','detach','remove_link'])
            self.assertFalse(p.CONFIGURED.exists())

    def test_collision_before_attach_cannot_remove_or_reconfigure_existing_guest(self):
        with patch.object(route.runtime,'linked',return_value=True), self.assertRaises(ValueError):
            self.launch()
        self.assertFalse(self.events)

    def test_failed_live_configuration_never_rolls_back_running_route(self):
        self.events=['attach']
        self.committed = True
        self.failure = 'playbook'
        with self.assertRaisesRegex(ValueError,self.failure):
            self.launch('configure',running=True)
        self.assertNotIn('shutdown',self.events)
        self.assertNotIn('disable',self.events)

    def test_acpi_timeout_keeps_filter_and_link(self):
        self.failure = 'shutdown'
        with self.assertRaisesRegex(ValueError,'shutdown'):
            route.remove(self.profile,self.binding,[])
        self.assertEqual(self.events,['shutdown'])

    def test_helper_mismatch_is_rejected_before_attach(self):
        guest = route.alpine.HELPER
        sha = hashlib.sha256((route.SCRIPTS/'parallel_alpine.py').read_bytes()).hexdigest()
        net = self.peers['net_uuid']
        record = dict(uuid=net,mac=self.peers['wan_peer'],sha256=sha)
        with (patch.object(route.alpine,'available'),
              patch.object(route.lan,'run',return_value=json.dumps(record)) as registration,
              patch.object(route.access,'output',return_value=sha+'  '+guest) as actual):
            route.check_helper([],self.profile,net)
            actual.return_value = '0'*64+'  '+guest
            with self.assertRaises(ValueError):
                route.check_helper([],self.profile,net)
            registration.return_value = json.dumps(dict(record,uuid=str(uuid4())))
            with self.assertRaises(ValueError):
                route.check_helper([],self.profile,net)
            self.assertEqual(actual.call_count,2)

    def test_degraded_stop_skips_connectivity_checks(self):
        with (patch.object(route,'primary_ssh',return_value=(self.peers['primary_uuid'],self.peers['net_uuid'],[])),
              patch.object(endpoint,'deployed'),patch.object(route.lan,'routes'),
              patch.object(route.runtime,'present',return_value=True)):
            route.execute('stop',self.tmp,self.profile,None)
        self.assertNotIn('probe',self.events)
        self.assertIn('shutdown',self.events)
        self.assertNotIn('primary_check',self.events)


class AllGateways(unittest.TestCase):
    def test_all_is_exclusive_and_status_only(self):
        self.assertTrue(route.options(['status','--all']).all)
        self.assertFalse(route.options(['status']).all)
        for args in (['start'],['stop'],['configure'],['uri'],
                     ['status','--node=sys-openbsd'],['status','--node','sys-netbsd']):
            with self.subTest(args=args),redirect_stderr(StringIO()),self.assertRaises(SystemExit):
                route.options([*args,'--all'])

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.primary = endpoint.Endpoint('10.137.0.17',3022)
        self.selected = {}
        self.bindings = {}
        for i,node in enumerate(route.profiles.NODES.values()):
            profile = dict(node.metadata(),uuid=str(uuid4()),ip=f'10.137.0.{40+i}',port=4000+i,
                           admin='test',primary=self.primary.uri)
            self.selected[node] = profile
            binding = dict(wan_peer=node.mac(profile['uuid'],'alpine'),inode=str(100+i))
            self.bindings[node] = binding
            record = self.tmp/(node.NAME+'.json')
            self.enterContext(patch.object(node,'DIRECTORY',self.tmp/node.NAME))
            route.write_json(record,binding,replace=False)
            self.enterContext(patch.object(node,'CONFIGURED',record))
            self.enterContext(patch.object(node,'load',return_value=profile))
        def fake(module,name,**kwargs):
            return self.enterContext(patch.object(module,name,**kwargs))
        fake(route.subprocess,'Popen',side_effect=AssertionError('unexpected command'))
        fake(endpoint,'deployed',return_value=self.primary)
        fake(route,'primary_ssh',return_value=('fw','net',[]))
        fake(route.access,'identity',side_effect={'sys-firewall':'fw','sys-net':'net'}.__getitem__)
        fake(route.lan,'routes',return_value={})
        fake(route,'check_primary',return_value='test')
        fake(route,'check_helper')
        fake(route,'primary_audit')
        fake(route,'check_link')
        fake(route.disk,'machine')
        fake(route.disk,'verify',side_effect=lambda profile,*a,**kw:self.bindings[route.profiles.for_profile(profile)])
        self.present = fake(route.runtime,'present',return_value=True)
        fake(route.runtime,'attached',return_value=True)
        self.filters = fake(route.runtime,'verify_filters')
        self.check_routes = fake(route,'routes_ok')
        self.policy = fake(route,'policy',return_value='committed')
        self.ssh = fake(route,'gateway_ssh')
        self.probe = fake(route.transition,'probe')
        for name in ('launch','snapshot','remove','write_json'):
            fake(route,name,side_effect=AssertionError('status mutated state'))

    def status(self):
        route.status_all(self.tmp,self.selected,None)

    def test_cli_loads_both_registrations_under_one_lock(self):
        setup = self.enterContext(patch.object(route.service_state,'setup_lock'))
        self.enterContext(patch.object(route.development,'development'))
        self.enterContext(patch.object(route.admin_key,'prepare',return_value='key'))
        self.enterContext(patch.object(route.admin_key,'usable'))
        self.enterContext(patch.object(route.os,'geteuid',return_value=1000))
        self.enterContext(patch.dict(route.os.environ,{},clear=True))
        self.enterContext(patch.object(route.sys.stdin,'isatty',return_value=True))
        receipts = [self.enterContext(patch.object(node,'receipt')) for node in self.selected]
        self.enterContext(patch.object(route.locations,'IMAGES',self.tmp))
        (self.tmp/'.netvm-exchange.pending').touch()
        route.main(['status','--all'])
        setup.assert_called_once()
        for node in self.selected:
            with self.assertRaisesRegex(ValueError,'замена дисков'):
                route.main(['start','--node',node.NAME])
        for read,data in zip(receipts,self.selected.values(),strict=True):
            read.assert_called_once_with(data)
        self.assertEqual(self.probe.call_count,3)

    def test_three_simultaneous_probes_bracketed_by_both_filter_and_policy_checks(self):
        barrier = threading.Barrier(3,timeout=5)
        self.probe.side_effect = lambda ep:barrier.wait()
        self.status()
        expected = [self.primary,*(node.pair(profile) for node,profile in self.selected.items())]
        self.assertCountEqual([c.args[0] for c in self.probe.call_args_list],expected)
        self.assertEqual([c.args[0] for c in self.filters.call_args_list],list(self.selected.values())*2)
        self.assertEqual([c.args[1] for c in self.policy.call_args_list],['check']*4)
        for call,node in zip(self.ssh.call_args_list,self.selected,strict=True):
            self.assertEqual(call.args,(self.tmp/node.NAME,self.selected[node]))
            self.assertFalse(call.kwargs['starting'])
        self.assertEqual(self.check_routes.call_count,2)

    def test_missing_node_does_not_silently_reduce_coverage(self):
        self.present.side_effect = [True,False]
        with self.assertRaisesRegex(ValueError,'sys-netbsd'):
            self.status()
        self.probe.assert_not_called()
        self.check_routes.assert_called_once()

    def test_lost_policy_after_probes_invalidates_result(self):
        self.policy.side_effect = ['committed']*3+['expired']
        with self.assertRaisesRegex(ValueError,'sys-netbsd'):
            self.status()
        self.assertEqual(self.probe.call_count,3)
        self.assertEqual(self.check_routes.call_count,2)

    def test_one_failed_probe_names_the_node_and_checks_routes(self):
        def probe(ep):
            if ep==p.pair(self.selected[p]):
                raise ValueError('bad endpoint')
        self.probe.side_effect = probe
        with self.assertRaisesRegex(ValueError,'sys-openbsd'):
            self.status()
        self.assertEqual(self.probe.call_count,3)
        self.assertEqual(self.check_routes.call_count,2)
