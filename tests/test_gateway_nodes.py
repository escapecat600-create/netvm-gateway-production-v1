"""Plan and prepare nodes without touching libvirt, SSH, the NIC or real profiles."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import hashlib
from pathlib import Path
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import endpoint
import gateway_nodes as graph
import parallel_profile as profiles
import parallel_image as image
import parallel_platform as platform
import parallel_route as route
import parallel_service as service
import parallel_alpine_v2 as v2
from state_file import write_json


class Plan(unittest.TestCase):
    def test_select_by_role_and_preserve_ids_when_reordered(self):
        self.assertEqual(graph.aliases(reversed(graph.ADDITIONAL)),graph.ALIASES)
        for node in graph.ADDITIONAL:
            self.assertEqual(route.options(['status','--node',node.role]).node,node.name)
            self.assertEqual(route.options(['status','--node',node.name]).node,node.name)
        a,b = graph.ADDITIONAL
        with self.assertRaises(ValueError):
            graph.aliases((a,replace(b,role=a.role)))
        with self.assertRaises(ValueError):
            graph.aliases((a,replace(b,name=a.role)))

    def test_role_plan_does_not_depend_on_platform_names(self):
        output = StringIO()
        with redirect_stdout(output):
            graph.deployment()
        for node in graph.ADDITIONAL:
            self.assertIn(f'{node.role} [socks] → uplink',output.getvalue())
            self.assertNotIn(node.system,output.getvalue())

    def test_graph_file_branches_and_repeated_os(self):
        plan = graph.read_plan((ROOT/'examples/routes.json').read_text())
        self.assertEqual([n.name for n in graph.path_to_root(plan,'client-a')],['client-a','middle','exit'])
        self.assertEqual([n.name for n in graph.path_to_root(plan,'client-b')],['client-b','exit'])
        self.assertEqual(sum(n.name=='exit' for n in plan),1)
        with self.assertRaises(ValueError):
            graph.path_to_root(plan,'unknown')
        for data in ('[]','[{"name":"a","name":"b"}]','{}','[null]',
                     '[{"system":"os","service":"s","name":"x","upstream":"x"}]',
                     '[{"system":"os","service":"s","name":"x","upstream":"sys-net","command":"start"}]'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                graph.read_plan(data)

    def test_deep_plan(self):
        stages = [graph.Stage(f'step-{i}','netbsd','socks',f'step-{i-1}' if i else 'sys-net')
                  for i in range(1500)]
        ordered = graph.sequence(reversed(stages),{'sys-net'})
        self.assertEqual(tuple(stages),ordered)
        self.assertEqual(graph.path_to_root(ordered,'step-1499'),tuple(reversed(stages)))

    def test_graph_orders_mixed_depth_and_same_os(self):
        a,b = graph.ADDITIONAL
        c = replace(b,name='sys-third',link='netvm-third',bridge='virbr-third',directory='.netvm-third',
                    upstream=a.name,segment='10.137.4.0/30')
        d = replace(c,name='sys-fourth',link='netvm-fourth',bridge='virbr-fourth',directory='.netvm-fourth',
                    upstream=c.name,segment='10.137.5.0/30',service='other')
        self.assertEqual(graph.order([d,c,a,b],{'sys-net'}),(a,c,d,b))
        with self.assertRaises(ValueError):
            service.resolve(d)
        self.assertIs(platform.resolve(d),platform.resolve(b))

    def test_cycle_missing_parent_and_colliding_resources(self):
        a,b = graph.ADDITIONAL
        for bad in (dict(upstream=b.name),dict(upstream='missing'),dict(name=a.name),
                    dict(segment=a.segment),dict(bridge=a.bridge),dict(link=a.link),
                    dict(directory=a.directory),dict(segment='10.137.1.0/30'),dict(segment='10.137.0.4/30')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                graph.order([a,replace(b,**bad)],{'sys-net'})
        with self.assertRaises(ValueError):
            graph.order([replace(a,upstream=b.name),replace(b,upstream=a.name)],{'sys-net'})

    def test_default_and_explicit_nodes(self):
        self.assertEqual(route.options(['status']).node,'sys-openbsd')
        for p in profiles.NODES.values():
            p.check_manifest()
            self.assertEqual(route.options(['start','--node',p.NAME]).node,p.NAME)
            self.assertIs(profiles.for_system(p.SYSTEM),p)
            self.assertEqual(v2.NETWORKS[p.NAME],p.node.segment)
        with redirect_stderr(StringIO()),self.assertRaises(SystemExit):
            route.options(['stop','--node','sys-firewall'])
        with redirect_stderr(StringIO()),self.assertRaises(SystemExit):
            route.options(['stop','--node','sys-openbsd','--node=sys-netbsd'])


class Profiles(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/'infra').mkdir()
        (self.root/'infra/terraform.tfstate').touch()
        (self.root/'PROJECT_MANIFEST.yaml').write_bytes((ROOT/'PROJECT_MANIFEST.yaml').read_bytes())
        self.first=endpoint.Endpoint('10.137.0.35',24001)
        self.enterContext(patch.object(endpoint,'deployed',return_value=self.first))
        self.pub='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI'+'A'*43
        nodes={item.name:profiles.Gateway(item,self.root) for item in graph.ADDITIONAL}
        self.enterContext(patch.dict(profiles.NODES,nodes,clear=True))
        self.ob,self.nb=nodes.values()
        self.enterContext(patch.object(profiles,'OPENBSD',self.ob))
        self.enterContext(patch.object(profiles,'NETBSD',self.nb))
        self.opened=self.ob.select(self.pub,ip='10.137.0.51',port=31001)
        self.pair=self.ob.pair(self.opened)

    def test_no_shared_values_across_stopped_profiles(self):
        previous=self.ob.PROFILE.read_bytes()
        self.assertNotIn('node',self.opened)
        for kwargs in (dict(ip=self.pair.ip),dict(port=self.pair.port),dict(ip=self.first.ip)):
            with self.assertRaises(ValueError):
                self.nb.select(self.pub,**kwargs)
            self.assertFalse(self.nb.PROFILE.exists())
        with patch.object(endpoint,'generate',side_effect=[self.pair,endpoint.Endpoint('10.137.0.52',32001)]):
            data=self.nb.select(self.pub)
        self.assertEqual(self.nb.select(self.pub),data)
        self.assertEqual(self.ob.PROFILE.read_bytes(),previous)
        self.assertEqual(self.ob.load(),self.opened)
        self.assertIs(profiles.for_profile(data),self.nb)
        self.assertEqual(self.nb.pair(data),('10.137.0.52',32001))
        for bad in (dict(node=self.ob.NAME),dict(system='openbsd'),dict(upstream=self.ob.NAME),
                    dict(uuid=self.opened['uuid']),dict(token=self.opened['token'])):
            write_json(self.nb.PROFILE,dict(data,**bad),replace=True)
            with self.assertRaises(ValueError):
                self.nb.load()
        with self.assertRaises(ValueError):
            self.ob.load()
        self.assertEqual(self.ob.load(recovery=True),self.opened)

    def test_base_only_retry_is_idempotent_and_independent_of_service(self):
        lock=self.root/'lock'
        lock.touch()
        key=self.root/'admin.pub'
        key.write_text(self.pub)
        guestkey=self.pub[:-43]+'B'*43
        calls=[]
        def build(root,target,ip,pub,*,node):
            self.assertIs(node,self.nb.node)
            self.assertEqual((root,pub),(self.root,self.pub))
            target.write_bytes(b'qcow2')
            target.chmod(0o600)
            calls.append(ip)
            return guestkey
        spec=platform.Platform('NetBSD',build,None)
        with (patch.dict(platform.PLATFORMS,netbsd=spec),
              patch.object(image.development,'LOCK',lock),
              patch.object(image.service_state,'setup_lock'),
              patch.object(image.development,'check_markers'),
              patch.object(image.admin_key,'prepare',return_value=key),
              patch.object(image.shutil,'disk_usage',return_value=SimpleNamespace(free=9<<30)),
              patch.object(image,'validate_image'),patch.object(service,'prepare') as prepare):
            image.prepare(node=self.nb.NAME,base_only=True)
            prepare.assert_not_called()
            image.prepare(node=self.nb.NAME)
            prepare.assert_called_once_with(self.nb)
        data=self.nb.load()
        self.assertEqual(calls,[data['ip']])
        self.assertEqual(self.nb.receipt(data)[0]['wan'],'10.137.3.2')
        self.assertFalse(self.ob.BUNDLE.exists())
        self.assertEqual(self.opened,self.ob.load())
        with self.assertRaises(ValueError):
            self.nb.receipt(self.opened)

    def test_helper_registration_is_per_node(self):
        data=self.nb.select(self.pub)
        mac=self.nb.mac(data['uuid'],'alpine')
        digest=hashlib.sha256(v2.source()).hexdigest()
        record=dict(uuid='net',mac=self.ob.mac(self.opened['uuid'],'alpine'),
                    netbsd_mac=mac,sha256=digest)
        with (patch.object(route.alpine,'available'),
              patch.object(route.access,'output',return_value=digest+' '+route.alpine.HELPER),
              patch.object(route.lan,'run',side_effect=lambda *a:route.json.dumps(record))):
            route.check_helper([],data,'net')
            route.check_helper([],self.opened,'net')
            with patch.object(v2,'source',return_value=b'local update'):
                with self.assertRaises(ValueError):
                    route.check_helper([],data,'net')
                route.check_helper([],data,'net',recovery=True)
                record['sha256']='1'*64
                with self.assertRaises(ValueError):
                    route.check_helper([],data,'net',recovery=True)
                record['sha256']=digest
            record['netbsd_mac']=record['mac']
            with self.assertRaises(ValueError):
                route.check_helper([],data,'net')
            del record['netbsd_mac']
            with self.assertRaises(ValueError):
                route.check_helper([],data,'net')

    def test_netbsd_does_not_run_openbsd_playbook(self):
        data=self.nb.select(self.pub)
        spec=service.resolve(self.nb.node)
        self.assertIsNot(spec,service.resolve(self.ob.node))
        with (patch.object(route.access,'playbook') as play,
              patch.object(v2,'run',return_value='committed') as policy):
            self.assertEqual(route.policy([], 'check',data,'mac'),'committed')
            policy.assert_called_once_with([],'check',data['token'],'mac')
            play.assert_not_called()
