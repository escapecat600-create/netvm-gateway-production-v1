"""Verify the offline policy and role handoff without invoking Ansible."""
import copy
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from jinja2 import Environment, StrictUndefined
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import lab_3proxy
import socks_blocklist as rules
import ssh_access as access


class Destinations(unittest.TestCase):
    def test_domain_normalization_and_ip_networks(self):
        data = (' # Comment\r\n EXAMPLE.Org. \r\nexample.org\n192.0.2.3/32\n192.0.2.3\n'
                '198.51.100.0/24\nxn--e1afmkfd.xn--p1ai\n')
        self.assertEqual(rules.parse(data),['example.org','192.0.2.3','198.51.100.0/24','xn--e1afmkfd.xn--p1ai'])
        self.assertEqual(rules.parse('# empty\n\n'),[])

    def test_reject_ambiguous_networks_directives_and_urls(self):
        for value in ('*','*.test','example.test:443','https://example.test/','192.0.2.1/24',
                      '0.0.0.0/0','192.0.2.256','127.1','01.1.1.1','2001:db8::1','example..org',
                      'bad-.test','-x.test','x.'+'b'*64,'пример.рф','a.test,b.test','a.test *',
                      'a.test\rallow *','allow *','$file.test','{{ secret }}','x.test\x00'):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError,'строка 2') as error:
                rules.parse('valid.test\n'+value)
            self.assertNotIn('secret',str(error.exception))

    def test_require_regular_safe_file(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root/rules.NAME
            with self.assertRaises(FileNotFoundError):
                rules.load(root)
            path.symlink_to(ROOT/rules.NAME)
            with self.assertRaises(OSError):
                rules.load(root)
            path.unlink()
            os.mkfifo(path)
            with self.assertRaises(ValueError):
                rules.load(root)
            path.unlink()
            path.write_text('foo.test')
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                rules.load(root)

    def test_exact_denials_precede_the_only_allow_in_both_modes(self):
        targets = rules.parse('foo.test\n192.0.2.3\n198.51.100.0/24')
        for login in ({},dict(netvm_socks_user='web',netvm_socks_password='test-only')):
            values = dict(lab_3proxy.inventory(),netvm_socks_deny=targets,**login)
            user = login.get('netvm_socks_user','*')
            lines = lab_3proxy.config(values=values).splitlines()
            acl = [line for line in lines if line.startswith(('allow ','deny '))]
            self.assertEqual(acl,[f'deny * * {item} * CONNECT' for item in targets]+[
                f'allow {user} 10.137.0.2 * * CONNECT','deny *'])

    def test_role_refuses_missing_or_unsafe_variable_before_changes(self):
        tasks = yaml.safe_load((ROOT/'ansible/roles/freebsd_gateway/tasks/main.yml').read_text())
        env = Environment(undefined=StrictUndefined)
        env.tests['match'] = lambda s,pattern: bool(re.match(pattern,s))
        checks = [env.compile_expression(expr) for expr in tasks[1]['assert']['that']]
        self.assertFalse(all(check() for check in checks))
        for items,ok in (([],True),(['x.test','192.0.2.0/24'],True),(['x.test\nallow *'],False),
                         ('x.test',False),({'x.test':1},False),(['$include'],False)):
            self.assertEqual(all(c(netvm_socks_deny=items) for c in checks),ok)

    def test_private_snapshot_and_stop_if_policy_changes(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root/rules.NAME
        path.write_text('example.test\n')
        path.chmod(0o644)
        shutil.copytree(ROOT/'ansible/roles',root/'ansible/roles')
        for name in ('ansible.cfg','site.yml'):
            shutil.copyfile(ROOT/'ansible'/name,root/'ansible'/name)
        work = root/'private'
        work.mkdir()
        inventory = {'all':{'hosts':{'sys-firewall':{'lan_ip':'10.137.0.5'}}}}
        original = copy.deepcopy(inventory)
        def verify(cmd,**kwargs):
            self.assertIn('--syntax-check',cmd)
            self.assertNotIn('example.test',' '.join(cmd))
            staged = yaml.safe_load((kwargs['cwd']/'inventory.yml').read_text())
            self.assertEqual(staged['all']['hosts']['sys-firewall']['netvm_socks_deny'],['example.test'])
            path.write_text('# different\n')
        with patch.object(access,'ROOT',root),patch.object(access,'identity',return_value='id'), \
             patch.object(access.socks_auth,'load',return_value=None),patch.object(subprocess,'run',side_effect=verify) as run:
            with self.assertRaisesRegex(ValueError,'Изменился список'):
                access.playbook(work/'ssh.conf',inventory,'id','id',None)
            run.assert_called_once()
        self.assertEqual(inventory,original)
