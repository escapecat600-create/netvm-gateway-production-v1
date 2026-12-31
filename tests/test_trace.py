import io
import json
import shutil
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import trace_freebsd as trace
import endpoint


class Trace(unittest.TestCase):
    def test_isolation(self):
        args = trace.command()
        self.assertIn('-nodefaults', args)
        self.assertEqual([args[i+1] for i, a in enumerate(args) if a == '-netdev'],
                         ['hubport,id=n0,hubid=0', 'hubport,id=n1,hubid=1'])
        self.assertEqual([args[i+1] for i, a in enumerate(args) if a == '-drive'],
                         ['file=test.qcow2,if=virtio,format=qcow2',
                          'file=seed.iso,if=ide,index=2,media=cdrom,format=raw,readonly=on'])
        self.assertNotIn('sys-firewall.qcow2', str(args))

    @patch('sys.stdout', new_callable=io.StringIO)
    def test_filter(self, out):
        trace.summarize(b'nuageinit: error parsing nocloud network-config secret\n')
        self.assertIn('error parsing nocloud network-config', out.getvalue())
        self.assertNotIn('secret', out.getvalue())

    def test_missing_result(self):
        with self.assertRaisesRegex(ValueError, 'LAN'):
            trace.check_result(b'login:')

    def test_iso(self):
        for ep in (endpoint.LEGACY,endpoint.Endpoint('10.137.0.168',32164)):
            with self.subTest(ep=ep):
                self.render_iso(ep)

    def render_iso(self,ep):
        import subprocess
        import tempfile
        import plan_infra
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)/'work'
            work.mkdir()
            infra = Path(tmp)/'infra'
            infra.mkdir()
            for name in ('variables.tf','nodes.auto.tfvars','network-config.yaml.tftpl',
                         'user-data.yaml.tftpl','endpoint.tf'):
                shutil.copyfile(plan_infra.INFRA/name,infra/name)
            if ep!=endpoint.LEGACY:
                settings = Path(tmp)/endpoint.PROFILE
                settings.write_text(json.dumps(ep.variables()))
                settings.chmod(0o600)
            (work/'user-data').write_text('#cloud-config\nusers:\n  - name: root\n    ssh_authorized_keys: ["ssh-ed25519 AAAA"]\nruncmd:\n  - echo original\n')
            (work/'meta-data').write_text('instance-id: test\n')
            (work/'network-config').write_text('')
            subprocess.run(['xorriso','-as','mkisofs','-quiet','-V','CIDATA','-R','-o','original.iso',
                            'user-data','meta-data','network-config'], cwd=work,check=True)
            for name in ['user-data','meta-data','network-config']:
                (work/name).unlink()
            with patch.object(plan_infra,'INFRA',infra):
                trace.build_seed(work)
            subprocess.run(['xorriso','-osirrox','on','-indev','seed.iso','-extract','/','readback'],
                           cwd=work, check=True)
            plan_infra.check_network_config((work/'readback/network-config').read_text(),ep)
            user = (work/'readback/user-data').read_text()
            self.assertIn('NETVM_DONE',user)
            self.assertIn('ifconfig_vtnet0="inet '+ep.ip+' netmask',user)
            self.assertIn('laddr='+ep.ip+',lport=22',user)

    def test_guest_script(self):
        import subprocess
        script = trace.guest_probe('AAAA','10.137.0.27')
        subprocess.run(['/bin/sh', '-n'], input=script, text=True, check=True)
        self.assertTrue(script.startswith('/usr/sbin/daemon '))
        self.assertIn('onestatus', script)
        self.assertIn('ssh-keyscan -T 4 -t ed25519 10.137.0.27',script)
        self.assertNotIn(' restart', script)

    def test_conflicting_markers(self):
        data = b'login:\n' + b''.join(f'NETVM_{k}_OK\n'.encode() for k in trace.PROBES)
        trace.check_result(data)
        with self.assertRaisesRegex(ValueError, 'SSHD'):
            trace.check_result(data + b'NETVM_SSHD_FAIL\n')

    def test_tcg(self):
        args = trace.command(False)
        self.assertIn('pc,accel=tcg', args)
        self.assertNotIn('host', args)
        self.assertIn('-nodefaults', args)
        self.assertEqual(args.count('-netdev'), 2)
