from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import review_freebsd as review
import test_plan


class Replacement(unittest.TestCase):
    def setUp(self):
        preview = test_plan.Preview()
        preview.setUp()
        preview.parameters()
        self.data = {'resource_changes':preview.items}
        self.changes = {i['address']: i['change'] for i in preview.items}
        for addr, change in self.changes.items():
            change['actions'] = ['delete','create'] if addr in review.REPLACE else ['no-op']
            change['before'] = dict(change['after'])
        self.changes[review.VM]['before']['id'] = 'uuid'
        self.changes[review.DISK_ID]['before']['id'] = review.DISK
        self.changes[review.ISO]['before']['id'] = review.SEED+';uuid'

    def check(self):
        review.validate(self.data, 'uuid', 'test-key')

    def test_allowed(self):
        self.check()

    def test_replacement_does_not_migrate_or_reenable_autostart(self):
        change = self.changes[review.VM]
        for side in ('before','after'):
            with self.subTest(side=side), patch.dict(change[side],autostart=True), \
                    self.assertRaisesRegex(ValueError,'Автозапуск|autostart'):
                self.check()
        with patch.dict(change['after'],running=False),self.assertRaisesRegex(ValueError,'running'):
            self.check()

    def test_autostart_drift_is_not_normalized_alongside_cmdline(self):
        pair = self.empty_device('cmdline')
        self.data['resource_drift'][0]['change']['before']['autostart'] = True
        with self.assertRaisesRegex(ValueError,'Расхождений'):
            review.validate(self.data,'uuid','test-key',pair)

    def test_no_network_or_inventory_changes(self):
        for addr in ('local_file.ansible_inventory', 'libvirt_network.netvm_wan'):
            with patch.dict(self.changes[addr], actions=['update']), self.assertRaises(ValueError):
                self.check()

    def test_bad_ids(self):
        for addr in review.REPLACE:
            with patch.dict(self.changes[addr]['before'], id='other'), self.assertRaises(ValueError):
                self.check()

    def test_wrong_operation(self):
        for actions in (['create'], ['no-op'], ['delete'], ['create','delete']):
            with patch.dict(self.changes[review.VM], actions=actions), self.assertRaises(ValueError):
                self.check()

    def test_drift(self):
        self.data['resource_drift'] = [{}]
        with self.assertRaises(ValueError):
            self.check()

    def test_bad_seed(self):
        self.changes[review.ISO]['after']['network_config'] = ''
        with self.assertRaises(ValueError):
            self.check()

    def test_drift_summary_redacts_values(self):
        import io
        self.data['resource_drift'] = [dict(address=review.VM, change=dict(actions=['update'],
            before={'network_interface':[{'addresses':None}], 'secret':'private'},
            after={'network_interface':[{'addresses':[]}], 'secret':'changed'}))]
        with patch('sys.stdout', new_callable=io.StringIO) as out, self.assertRaisesRegex(ValueError,'Расхождений'):
            self.check()
        self.assertIn('network_interface[0].addresses (null → [])',out.getvalue())
        self.assertIn('[PLAN]',out.getvalue())
        for value in ('secret','private','changed'):
            self.assertNotIn(value,out.getvalue())

    def test_incomplete(self):
        for k,v,msg in [('complete',False,'не завершил'),('errored',True,'ошибке'),
                        ('deferred_changes',[{}],'Отложено')]:
            with patch.dict(self.data,{k:v}), self.assertRaisesRegex(ValueError,msg):
                self.check()

    def test_explain_only_saved_plan(self):
        with patch.object(Path,'read_text',return_value='[INFO] Закрытый каталог root /var/tmp/netvm-review.12345678'), patch.object(review.plan,'run',side_effect=['0:700','','','{}']) as run:
            review.explain()
        self.assertEqual(run.call_args.args[-3:],('show','-json','/var/tmp/netvm-review.12345678/replacement.tfplan'))
        self.assertFalse(any('apply' in c.args or 'plan' in c.args for c in run.call_args_list))

    def empty_device(self, field='filesystem'):
        current = self.changes[review.VM]['before']
        current[field] = []
        self.data['resource_drift'] = [dict(address=review.VM, change=dict(
            actions=['update'], before=dict(current, **{field:None}), after=dict(current)))]
        return [review.ET.fromstring('<domain><name>sys-firewall</name><uuid>uuid</uuid><devices/></domain>') for _ in range(2)]

    def test_confirmed_empty(self):
        pair = self.empty_device()
        review.validate(self.data, 'uuid', 'test-key', pair)
        with self.assertRaises(ValueError):
            self.check()
        review.ET.SubElement(pair[1].find('devices'), 'filesystem')
        with self.assertRaises(ValueError):
            review.validate(self.data, 'uuid', 'test-key', pair)

    def test_other_empty(self):
        pair = self.empty_device('unrecognized')
        with self.assertRaises(ValueError):
            review.validate(self.data, 'uuid', 'test-key', pair)

    def test_second_difference(self):
        pair = self.empty_device()
        self.data['resource_drift'][0]['change']['before']['vcpu'] = True
        with self.assertRaises(ValueError):
            review.validate(self.data, 'uuid', 'test-key', pair)

    def test_unknown_planned_device(self):
        pair = self.empty_device()
        self.changes[review.VM]['after_unknown'] = {'filesystem': True}
        with self.assertRaises(ValueError):
            review.validate(self.data, 'uuid', 'test-key', pair)
