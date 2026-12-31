"""Fresh deployment, retries, loss of configuration and offline OpenTofu evaluation."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml
from jinja2 import Template

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import endpoint as e
import plan_infra as plan
import test_plan


class Endpoint(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root/e.PROFILE
        self.infra = self.path.parent
        self.state = self.infra/'terraform.tfstate'
        self.inventory = self.root/'ansible/inventory.yml'
        for name in ('PROJECT_MANIFEST.yaml','infra/variables.tf','infra/endpoint.tf','infra/nodes.auto.tfvars',
                     'config.env','scripts/endpoint.py','scripts/profiles.py','scripts/pci_audit.py',
                     'scripts/locations.py','scripts/firewall_os.py','scripts/state_file.py','netvm'):
            target = self.root/name
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT/name,target)
        self.inventory.parent.mkdir()
        self.inventory.write_text(yaml.safe_dump(e.expected_inventory(self.root,e.LEGACY)))

    def test_bounds_and_exclusions(self):
        for number, expected in ((0,1025),(40054,41079),(40055,41081),(64509,65535)):
            with patch.object(e.secrets,'randbelow',return_value=number) as rand, \
                 patch.object(e.secrets,'choice',side_effect=lambda pool: pool[-1]) as choose:
                self.assertEqual(e.generate(),e.Endpoint('10.137.0.254',expected))
                rand.assert_called_once_with(64510)
                self.assertEqual(set(choose.call_args.args[0]),
                                 {f'10.137.0.{i}' for i in range(1,255) if i not in (2,10)})

    def test_manual_endpoint_and_partial_override(self):
        for options in ({'ip':'10.137.0.57'}, {'port':65535},
                        {'ip':'10.137.0.1','port':1025}, {'ip':e.LEGACY.ip,'port':e.LEGACY.port}):
            with self.subTest(options=options), patch.object(e,'generate',return_value=e.Endpoint('10.137.0.50',1050)):
                pair=e.prepare(self.root,**options)
                self.assertEqual(pair,e.Endpoint(options.get('ip','10.137.0.50'),options.get('port',1050)))
                self.assertEqual(e.prepare(self.root,**options),pair)
                self.assertEqual(e.prepare(self.root),pair)
                for changed in ({'ip':'10.137.0.51'},{'port':2000}):
                    with self.assertRaises(ValueError):
                        e.prepare(self.root,**changed)
                self.assertEqual(e.current(self.root),pair)
                self.path.unlink()

    def test_retry_and_template_transition(self):
        pair=e.prepare(self.root)
        self.assertNotEqual(pair.ip,e.LEGACY.ip)
        self.assertNotEqual(pair.port,e.LEGACY.port)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        with patch.object(e,'generate',side_effect=AssertionError('unexpected reselection')):
            self.assertEqual(e.prepare(self.root),pair)
        self.assertEqual(e.inventory_v1(self.root,allow_template=True),e.expected_inventory(self.root,pair))
        with self.assertRaises(ValueError):
            e.deployed(self.root)
        self.state.touch()
        with self.assertRaises(ValueError):
            e.inventory_v1(self.root,allow_template=True)
        self.inventory.write_text(yaml.safe_dump(e.expected_inventory(self.root,pair)))
        self.assertEqual(e.deployed(self.root),pair)
        for args in (['bash','netvm','socks'],
                     ['bash','-ec','source ./config.env; echo "$SOCKS_URI"']):
            self.assertEqual(subprocess.check_output(args,cwd=self.root,text=True).strip(),pair.uri)
        self.path.unlink()
        with self.assertRaises(ValueError):
            e.deployed(self.root)
        with self.assertRaises(ValueError):
            e.prepare(self.root)
        self.assertFalse(self.path.exists())

    def test_existing_or_partial_state_never_allocates(self):
        for name in ('terraform.tfstate','terraform.tfstate.backup','.terraform.tfstate.lock.info'):
            marker=self.infra/name
            marker.touch()
            with self.assertRaises(ValueError):
                e.prepare(self.root)
            self.assertFalse(self.path.exists())
            self.assertEqual(e.deployed(self.root),e.LEGACY)
            marker.unlink()

    def test_unsafe_or_malformed_local_config(self):
        for ip in ('10.137.0.0','10.137.0.2','10.137.0.255','10.137.1.1','10.137.0.3/24','invalid'):
            with self.assertRaises(ValueError):
                e.validated(ip,2000)
        for port in (1024,0,65536,3012.0,'5000',True):
            with self.assertRaises(ValueError):
                e.validated('10.137.0.9',port)
        raw=json.dumps(e.Endpoint('10.137.0.9',2000).variables())
        for data in ('', 'null', '{}',raw.replace('2000','2000,"socks_port":3000'),raw[:-1]+',"nodes":{}}'):
            self.path.write_text(data)
            with self.assertRaises(ValueError):
                e.prepare(self.root)
            self.assertEqual(self.path.read_text(),data)
        self.path.write_text(raw)
        self.path.chmod(0o666)
        with self.assertRaises(ValueError):
            e.current(self.root)
        self.path.unlink()
        self.path.symlink_to(self.root/'missing')
        with self.assertRaises(ValueError):
            e.prepare(self.root)

    def test_backup_copies_the_actual_profile_privately_with_state(self):
        pair=e.prepare(self.root)
        self.state.write_text('stand-in for private state')
        script=self.root/'scripts/backup_state.sh'
        shutil.copyfile(ROOT/'scripts'/script.name,script)
        sudo=self.root/'sudo'
        sudo.write_text('''#!/bin/bash
set -eu
case "$1" in
    install) shift 5; exec install "$@" ;;
    cmp|chmod) exec "$@" ;;
    *) exit 99 ;;
esac
''')
        sudo.chmod(0o700)
        env=dict(HOME=str(self.root),PATH=f'{self.root}:/usr/bin')
        subprocess.run(['/bin/bash',script],env=env,check=True)
        backup,=self.root.glob('netvm-state.*')
        local=backup/self.path.name
        self.assertEqual(local.stat().st_mode & 0o777,0o600)
        self.assertEqual(json.loads(local.read_text()),pair.variables())
        self.assertEqual((backup/'terraform.tfstate').read_text(),self.state.read_text())

    def test_concurrent_publication_keeps_winner(self):
        winner=e.Endpoint('10.137.0.8',60000)
        def publish_other(*_):
            self.path.write_text(json.dumps(winner.variables()))
            raise FileExistsError()
        with patch.object(os,'link',side_effect=publish_other):
            self.assertEqual(e.prepare(self.root),winner)

    def test_other_inventory_changes_never_overwritten(self):
        self.inventory.write_text(self.inventory.read_text().replace('allow_direct_dns: false','allow_direct_dns: true'))
        with self.assertRaises(ValueError):
            e.prepare(self.root)
        self.assertFalse(self.path.exists())

    def test_real_tofu_plan_without_providers(self):
        pair=e.prepare(self.root)
        (self.infra/'output.tf').write_text('output "node" { value = local.gateway_nodes["sys-firewall"] }')
        result=subprocess.run(['tofu','plan','-input=false','-out=offline.tfplan',
                               '-var=ssh_public_key_path=/unused'],cwd=self.infra,timeout=20,capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr)
        output=json.loads(subprocess.check_output(['tofu','show','-json','offline.tfplan'],cwd=self.infra,timeout=20))
        host=output['planned_values']['outputs']['node']['value']
        self.assertEqual((host['lan_ip'],host['socks_port']),pair)
        self.assertEqual(host['wan_ip'],'10.137.1.2')
        self.assertEqual(output['variables']['netvm_endpoint']['value'],pair.variables()['netvm_endpoint'])
        for name in ('pf.conf.j2','3proxy.cfg.j2'):
            raw=(ROOT/('services/socks' if name=='3proxy.cfg.j2' else 'ansible/roles/freebsd_gateway/templates')/name).read_text()
            rendered=Template(raw).render(**host)
            self.assertIn(pair.ip,rendered)
            self.assertIn(str(pair.port),rendered)

    def test_plan_and_cloudinit_must_agree_with_pair(self):
        preview=test_plan.Preview()
        preview.setUp()
        pair=e.prepare(self.root)
        resources=preview.parameters(pair)
        data={'resource_changes':preview.items,'variables':{'netvm_endpoint':
              {'value':pair.variables()['netvm_endpoint']}}}
        with patch.object(plan,'ROOT',self.root),patch.object(plan,'INFRA',self.infra):
            def check():
                return plan.check_parameters(data,'test-key',new=True)
            self.assertEqual(check(),pair)
            for resource, field, old, new in (
                ('local_file','content',str(pair.port),'1024'),
                ('libvirt_cloudinit_disk','user_data',pair.ip,e.LEGACY.ip),
                ('libvirt_cloudinit_disk','network_config',pair.ip,e.LEGACY.ip)):
                changes={field:resources[resource][field].replace(old,new)}
                with patch.dict(resources[resource],changes),self.assertRaises(ValueError):
                    check()
            self.path.unlink()
            with self.assertRaises(ValueError):
                check()
