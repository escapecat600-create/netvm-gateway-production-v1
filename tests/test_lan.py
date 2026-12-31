import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import prepare_lan as lan

TABLE = {'observed':{}, '-4':[{'dst':'default','dev':'wifi0'}], '-6':[]}


class LAN(unittest.TestCase):
    def test_routes(self):
        lan.check_routes(TABLE, False)
        for dst in ('10.0.0.0/8','10.137.0.2','10.137.1.0/24'):
            with self.assertRaises(ValueError):
                lan.check_routes({'-4':[{'dst':dst,'dev':'other'}]}, False)
        lan.check_routes({'-4':[{'dst':'10.137.0.0/24','dev':lan.BRIDGE}]}, True)

    def test_xml(self):
        xml = lan.XML.read_text()
        lan.check_xml(xml)
        for bad in (xml.replace('drop','trusted'), xml.replace('</network>',"<forward mode='nat'/></network>")):
            with self.assertRaises(ValueError):
                lan.check_xml(bad)

    def setup_lan(self, answer, active=False):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(lan,'ROOT',root))
        self.enterContext(patch.object(lan.sys.stdin,'isatty',return_value=True))
        self.enterContext(patch.dict(lan.os.environ, SSH_CONNECTION=''))
        self.enterContext(patch.object(lan,'run'))
        self.enterContext(patch.object(lan,'inspect',return_value=(lan.XML.read_text() if active else None,active,TABLE)))
        self.enterContext(patch('builtins.input',return_value=answer))
        self.enterContext(patch.object(lan,'verify'))
        return self.enterContext(patch.object(lan,'virsh'))

    def test_cancel(self):
        v = self.setup_lan('no')
        with self.assertRaises(ValueError):
            lan.prepare()
        v.assert_not_called()

    def test_create(self):
        v = self.setup_lan('YES')
        lan.prepare()
        self.assertEqual(v.call_args_list,[call('net-define',str(lan.XML)),call('net-start',lan.LAN),call('net-autostart',lan.LAN)])

    def test_reuse(self):
        v = self.setup_lan('YES', True)
        lan.prepare()
        v.assert_called_once_with('net-autostart',lan.LAN)

    def test_split_default(self):
        rows = [{'dst':dst,'dev':'tun9'} for dst in lan.SPLIT]
        table = {'-4':rows, '-6':[]}
        lan.check_routes(table, False)
        self.assertEqual(len(lan.defaults(table)), 2)
        import json
        with patch.object(lan, 'run', side_effect=[json.dumps(rows),'[]','[{}]',
                          '[{"dev":"tun9"}]','[{"dev":"tun9"}]']) as lookup:
            captured=lan.routes()
            self.assertEqual(len(lan.paths(captured)['-4']['paths']), 2)
            self.assertEqual(lookup.call_count, 5)
        for override in ({'dev':'other'}, {'table':42}, {'gateway':'192.0.2.1'}, {'type':'blackhole'}):
            other = {'-4':[rows[0],dict(rows[1],**override)], '-6':[]}
            with self.assertRaises(ValueError):
                lan.check_routes(other, False)
            if 'type' not in override:
                self.assertNotEqual(lan.defaults(table),lan.defaults(other))

    def test_external_paths_reject_each_project_bridge(self):
        for family in ('-4', '-6'):
            for bridge in ('virbr-netvm', 'virbr-netwan', 'virbr-netobs', 'virbr-netnbs'):
                paths = {'first': {'dev': 'tun9'}, 'second': {'dev': bridge}}
                table = {'observed': {family: {'paths': paths}}}
                with self.subTest(family=family, bridge=bridge), self.assertRaisesRegex(ValueError, 'мост проекта'):
                    lan.paths(table)

    def test_split_not_a_blanket_exception(self):
        pair = [{'dst':dst,'dev':'tun9'} for dst in lan.SPLIT]
        for rows in (pair[:1],pair[1:],pair+[{'dst':'10.137.0.0/24','dev':'tun9'}],
                     pair+[{'dst':'10.137.1.2','dev':'other'}]):
            with self.assertRaises(ValueError):
                lan.check_routes({'-4':rows,'-6':[]}, False)

    def test_changed_lookup_stops_before_define(self):
        v = self.setup_lan('YES')
        with patch.object(lan, 'paths', side_effect=[{'test':'tun9'}, {'test':'wifi0'}]):
            with self.assertRaises(ValueError):
                lan.prepare()
        v.assert_not_called()

    def test_changed_lookup_after_start(self):
        rows = [{'dst':dst,'dev':'tun9'} for dst in lan.SPLIT]
        table = {'-4':rows, '-6':[]}
        link = '[{"flags":["UP"],"addr_info":[{"local":"10.137.0.2","prefixlen":24}]}]'
        with patch.object(lan,'virsh',return_value=lan.XML.read_text()), \
                patch.object(lan,'run',side_effect=['',link]), \
                patch.object(lan,'routes',return_value=table), \
                patch.object(lan,'paths',return_value={'test':'wifi0'}):
            with self.assertRaisesRegex(ValueError,'изменились маршруты'):
                lan.verify(table, {'test':'tun9'})
