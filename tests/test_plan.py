import json
import tempfile
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import plan_infra as plan
import apply_infra as apply
import endpoint
import yaml


class Preview(unittest.TestCase):
    def setUp(self):
        self.items = [{'address': key, 'change': {'actions': ['create']}} for key in plan.EXPECTED]

    def test_preview(self):
        key = Path(self.enterContext(tempfile.TemporaryDirectory()))/'example.pub'
        key.write_text('test-key')
        ep = endpoint.Endpoint('10.137.0.250',64052)
        self.parameters(ep)
        def fake(*args):
            if 'vol-path' in args:
                return plan.BASE
            if 'show' in args:
                return json.dumps({'resource_changes':self.items,'variables':{
                    'netvm_endpoint':{'value':ep.variables()['netvm_endpoint']}}})
            return ''
        with patch.object(plan, 'run', side_effect=fake), patch.object(plan.subprocess, 'run') as invoke, \
                patch.dict(plan.os.environ, SSH_PUB_KEY=str(key)),patch.object(endpoint,'prepare') as prepare, \
                patch.object(endpoint,'selected',return_value=ep), \
                patch.object(endpoint,'inventory_v1',return_value=endpoint.expected_inventory(plan.ROOT,ep)):
            plan.main()
            prepare.assert_called_once()
            cmd = invoke.call_args.args[0]
            self.assertIn('plan', cmd)
            self.assertNotIn('apply', cmd)

    def test_unsafe_changes(self):
        for actions in (['delete'], ['update'], ['delete','create']):
            self.items[0]['change']['actions'] = actions
            with self.assertRaises(ValueError):
                plan.review({'resource_changes':self.items})

    def test_first_plan_rejects_drift(self):
        with self.assertRaisesRegex(ValueError,'state'):
            plan.review({'resource_changes':self.items,'resource_drift':[{}]})

    def test_collision(self):
        with patch.object(plan,'run',return_value='sys-firewall.qcow2  /images/sys-firewall.qcow2'):
            with self.assertRaisesRegex(ValueError,'STATE_MIGRATION'):
                plan.inventory()

    def parameters(self,ep=None):
        ep = ep or endpoint.current()
        cloud = (plan.INFRA/'user-data.yaml.tftpl').read_text()
        network = (plan.INFRA/'network-config.yaml.tftpl').read_text()
        for field, value in dict(lan_ip=ep.ip, wan_ip='10.137.1.2', upstream_gw='10.137.1.1').items():
            network = network.replace('${'+field+'}', value)
            cloud = cloud.replace('${node.'+field+'}', value)
        cloud = cloud.replace('${public_key}','test-key')
        resources = dict(
            libvirt_network=dict(name=plan.WAN, bridge='virbr-netwan', mode='none', autostart=True),
            libvirt_volume=dict(name='sys-firewall.qcow2',pool='default',format='qcow2',
                                base_volume_id=plan.BASE,size=8589934592),
            libvirt_domain=dict(name='sys-firewall',memory=512,vcpu=1,running=True,autostart=False,
                                network_interface=[dict(network_name=n) for n in (plan.LAN,plan.WAN)]),
            libvirt_cloudinit_disk=dict(name='sys-firewall-seed.iso',pool='default',network_config=network,user_data=cloud),
            local_file=dict(filename='./../ansible/inventory.yml',
                            content=yaml.safe_dump(endpoint.expected_inventory(plan.ROOT,ep))))
        for item in self.items:
            kind = item['address'].split('.')[0]
            item['type'] = kind
            item['change']['after'] = resources[kind]
        return resources

    def test_final_parameters(self):
        resources = self.parameters()
        plan.check_parameters({'resource_changes':self.items}, 'test-key')
        resources['libvirt_domain']['network_interface'].reverse()
        with self.assertRaises(ValueError):
            plan.check_parameters({'resource_changes':self.items}, 'test-key')

    def test_start_policy_must_be_explicit_and_known(self):
        self.parameters()
        changes = {item['type']:item['change'] for item in self.items}
        data = {'resource_changes':self.items}
        for kind, field, expected in [('libvirt_domain','autostart',False),
                                      ('libvirt_domain','running',True),
                                      ('libvirt_network','autostart',True)]:
            change = changes[kind]
            for value in (not expected, None, int(expected)):
                with self.subTest(kind=kind,field=field,value=value), \
                        patch.dict(change['after'],{field:value}), self.assertRaisesRegex(ValueError,field):
                    plan.check_parameters(data,'test-key')
            with patch.dict(change,after_unknown={field:True}), self.assertRaisesRegex(ValueError,field):
                plan.check_parameters(data,'test-key')
            with patch.dict(change['after']), self.assertRaisesRegex(ValueError,field):
                del change['after'][field]
                plan.check_parameters(data,'test-key')

    def test_bad_network_config(self):
        seed = self.parameters()['libvirt_cloudinit_disk']
        for bad in [None, '', '{}', seed['network_config'].replace('10.137.1.1','10.137.1.9')]:
            seed['network_config'] = bad
            with self.assertRaisesRegex(ValueError, 'network-config'):
                plan.check_parameters({'resource_changes':self.items}, 'test-key')

    def test_wrong_key(self):
        self.parameters()
        with self.assertRaises(ValueError):
            plan.check_parameters({'resource_changes':self.items}, 'wrong-key')

    def test_changed_inventory(self):
        self.parameters()['local_file']['content'] = 'all: {}'
        with self.assertRaises(ValueError):
            plan.check_parameters({'resource_changes':self.items}, 'test-key')

    def test_no_lan(self):
        with patch.object(plan,'run',side_effect=lambda *a: plan.BASE if 'vol-path' in a else ''):
            with self.assertRaisesRegex(ValueError, 'LAN'):
                plan.inventory(final=True)


class Postcheck(unittest.TestCase):
    def setUp(self):
        self.answers = {
            ('net-list','--name'):plan.WAN,
            ('list','--all','--autostart','--name'):'other-vm',
            ('list','--state-running','--name'):'sys-firewall',
            ('list','--name'):'sys-firewall',
            ('domstate','sys-firewall'):'running',
        }
        def virsh(*args):
            if args[0] in ('net-dumpxml','dumpxml'):
                return '<xml/>'
            return self.answers[args]
        self.enterContext(patch.object(apply.lan,'verify'))
        self.enterContext(patch.object(apply.lan,'virsh',side_effect=virsh))
        self.enterContext(patch.object(apply.plan,'run',return_value='[{"addr_info":[]}]'))
        self.enterContext(patch.object(apply,'network'))
        self.domain = self.enterContext(patch.object(apply,'domain'))

    def test_first_apply_requires_running_domain_without_autostart(self):
        apply.postcheck({}, {}, require_running=True)
        self.assertEqual(self.domain.call_count,2)
        self.answers['list','--all','--autostart','--name'] = 'sys-firewall'
        with self.assertRaisesRegex(ValueError,'автозапуск'):
            apply.postcheck({}, {}, require_running=True)

    def test_cold_backup_allows_stopped_domain_but_initial_apply_does_not(self):
        self.answers['list','--state-running','--name'] = ''
        self.answers['list','--name'] = ''
        self.answers['domstate','sys-firewall'] = 'shut off'
        with self.assertRaisesRegex(ValueError,'не работает'):
            apply.postcheck({}, {}, require_running=True)
        apply.postcheck({}, {})
        self.domain.assert_called_once()
