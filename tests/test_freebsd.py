import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import check_freebsd as check


class FreeBSD(unittest.TestCase):
    def setUp(self):
        self.ep = check.endpoint.Endpoint('10.137.0.66',19233)
        for getter in ('current','deployed'):
            self.enterContext(patch.object(check.endpoint,getter,return_value=self.ep))
        self.route = dict(dev=check.BRIDGE, prefsrc='10.137.0.2',dst=self.ep.ip)
        self.neighbor = dict(dst=self.ep.ip,lladdr='52:54:00:00:00:01',state=['REACHABLE'])
        self.lookup = self.enterContext(patch.object(check,'read'))
        self.lookup.side_effect = lambda *a: json.dumps([self.route if 'route' in a else self.neighbor])
        self.invoke = self.enterContext(patch.object(check.subprocess,'run'))
        self.invoke.side_effect = [subprocess.CompletedProcess([],0,'10.137.0.66 ssh-ed25519 test\n'),
                                   subprocess.CompletedProcess([],0,'256 SHA256:test example')]

    def test_guest(self):
        check.probe(self.neighbor['lladdr'])
        self.assertEqual([c.args[0][0] for c in self.invoke.call_args_list],['ssh-keyscan','ssh-keygen'])

        self.assertIn(self.ep.ip,self.invoke.call_args_list[0].args[0])
        self.assertTrue(all(self.ep.ip in call.args for call in self.lookup.call_args_list))

    def test_reject_legacy_route(self):
        self.route['dst']='10.137.0.10'
        with self.assertRaises(ValueError):
            check.probe(self.neighbor['lladdr'])
        self.invoke.assert_not_called()

    def test_wrong_address_same_mac(self):
        self.neighbor['dst']='10.137.0.10'
        with self.assertRaises(ValueError):
            check.probe(self.neighbor['lladdr'])
        self.assertEqual(self.invoke.call_count,1)

    def test_route(self):
        self.route['dev'] = 'another'
        with self.assertRaises(ValueError):
            check.probe(self.neighbor['lladdr'])
        self.invoke.assert_not_called()

    def test_neighbor(self):
        with self.assertRaises(ValueError):
            check.probe('52:54:00:00:00:02')
        self.assertEqual(self.invoke.call_count,1)

    def test_no_key(self):
        self.invoke.side_effect = [subprocess.CompletedProcess([],1,'')]
        with self.assertRaises(ValueError):
            check.probe(self.neighbor['lladdr'])

    def test_direct_arp(self):
        with patch.object(check.shutil, 'which', return_value='/usr/bin/arping'):
            self.invoke.side_effect = [subprocess.CompletedProcess([],0,'Unicast reply from 10.137.0.66 [52:54:00:00:00:01] 0.9ms','')]
            check.arp_probe(self.neighbor['lladdr'],self.ep.ip)
            self.assertEqual(self.invoke.call_args.args[0],['sudo','arping','-I',check.BRIDGE,
                                                           '-s',check.endpoint.HOST,'-c','3','-w','5',self.ep.ip])

    def test_missing_or_unexpected_arp_stops_before_ssh(self):
        with patch.object(check.shutil, 'which', return_value='/usr/bin/arping'):
            for rc, output in [(1,''),(0,'[52:54:00:00:00:02]'),(0,'[52:54:00:00:00:01] [52:54:00:00:00:02]')]:
                self.invoke.side_effect = [subprocess.CompletedProcess([],rc,output,'')]
                with self.assertRaises(ValueError):
                    check.probe(self.neighbor['lladdr'], direct_arp=True)
                self.assertEqual(self.invoke.call_args.args[0][1], 'arping')

    def test_seed_summary(self):
        self.lookup.side_effect = ['runcmd:\n - sysrc ifconfig_vtnet0="inet 10.137.0.66 netmask 255.255.255.0"\nsecret: hidden', '']
        with patch('builtins.print') as output:
            check.seed_summary({'network-config'})
        self.assertIn('найдено', str(output.call_args_list))
        self.assertIn('без настроек', str(output.call_args_list))
        self.assertNotIn('hidden', str(output.call_args_list))

    def test_seed_reports_exact_ip(self):
        for addr,found in [('10.137.0.66',True),('10.137.0.10',False)]:
            config={'ethernets':{'vtnet0':{'addresses':[addr+'/24']}}}
            self.lookup.side_effect=['runcmd: []',json.dumps(config)]
            with patch('builtins.print') as output:
                check.seed_summary({'network-config'})
            self.assertIs(output.call_args.args[1],found)

    def test_bad_seed_hidden(self):
        self.lookup.side_effect = ['broken: [hidden']
        with patch('builtins.print') as output:
            check.seed_summary(set())
        self.assertIn('ошибка разбора', str(output.call_args_list))
        self.assertNotIn('hidden', str(output.call_args_list))

    def test_scan_with_banner(self):
        row = '10.137.0.66 ssh-ed25519 test'
        for name in ('10.137.0.66','[10.137.0.66]:22'):
            scan = subprocess.CompletedProcess([],0,f'# 10.137.0.66:22 SSH-2.0-OpenSSH\n\n{name}\tssh-ed25519 test\n')
            self.assertEqual(check.parse_scan(scan,self.ep.ip),row)

    def test_scan_ambiguous(self):
        row = '10.137.0.66 ssh-ed25519 test\n'
        for value in (row*2, '10.137.0.11 ssh-ed25519 test',row+'unexpected',row.replace('ed25519','rsa')):
            with self.assertRaises(ValueError) as err:
                check.parse_scan(subprocess.CompletedProcess([],0,value),self.ep.ip)
            self.assertNotIsInstance(err.exception,check.NotReady)

    def test_scan_empty(self):
        with self.assertRaises(check.NotReady):
            check.parse_scan(subprocess.CompletedProcess([],1,'# OpenSSH\n'),self.ep.ip)
