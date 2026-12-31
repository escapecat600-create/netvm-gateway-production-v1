"""Offline checks for secret handling, CLI wiring and the pinned SSH channel."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import cli_options as cli
import endpoint
import socks_auth
import ssh_access as access


class Options(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/'infra').mkdir()
        self.enterContext(patch.object(endpoint,'ROOT',self.root))
        self.enterContext(patch.object(socks_auth,'ROOT',self.root))
        self.file = self.root/'private'/'credentials.json'
        self.enterContext(patch.object(socks_auth,'location',return_value=self.file))
        self.ep = endpoint.Endpoint('10.137.0.45',2048)
        self.auth = {'user':'alice','password':' s3crEt:"$#\\@ '}
        self.network = {'ssid':'Тест Wi-Fi "$','password':'wifi-pass-2026'}

    def test_setup_both_uses_prompt_and_file(self):
        secret = self.root/'psk'
        secret.write_text(self.network['password']+'\n')
        secret.chmod(0o600)
        with patch.object(sys.stdin,'isatty',return_value=True), patch.dict(os.environ,SSH_CONNECTION=''), \
             patch.object(cli.getpass,'getpass',return_value=self.auth['password']) as prompt:
            data = cli.parse('--setup',['--socks-login','alice','--socks-password','-','--socks-ip',self.ep.ip,
                '--socks-port','2048','--ssid',self.network['ssid'],'--wifi-password-file',str(secret)])
            prompt.assert_called_once()
        self.assertEqual(data,dict(address=dict(ip=self.ep.ip,port=2048),auth=self.auth,wifi=self.network))
        with patch.dict(os.environ):
            cli.handoff(data)
            self.assertEqual(cli.consume(),data)
            self.assertEqual(cli.consume(),{})
        for path in (secret, self.root/'link'):
            secret.chmod(0o644 if path==secret else 0o600)
            if path!=secret:
                path.symlink_to(secret)
            with self.assertRaises(ValueError):
                cli.parse('--wifi',['--ssid','ssid','--wifi-password-file',str(path)])

    def test_reject_before_setup(self):
        for args in (['--socks-ip','10.137.0.2'],['--socks-ip','10.137.1.3'],['--socks-port','1024'],
                     ['--socks-port','65536'],['--socks-password','unpaired'],['--wifi-password','unpaired'],
                     ['--ssid','A'*33,'--wifi-password','12345678'],['--ssid','abc','--wifi-password','short'],
                     ['--socks-user','bob','--socks-password','{{foo}}'],
                     ['--socks-user','bad!','--socks-password','pwd']):
            with self.subTest(args=args), self.assertRaises(ValueError):
                cli.parse('--setup',args)

    def test_dev_accepts_adapter_and_both_credentials_without_address_changes(self):
        data = cli.parse('--dev',['--adapter','ABCD:1234','--wifi-ssid',self.network['ssid'],
                                '--wifi-password',self.network['password'],'--socks-user',self.auth['user'],
                                '--socks-password',self.auth['password']])
        self.assertEqual(data,dict(adapter='ABCD:1234',wifi=self.network,auth=self.auth))
        self.assertEqual(cli.parse('--dev',[]),{})
        for args in (['--socks-ip','10.137.0.44'], ['--socks-port','12345'], ['--adapter','a','--adapter','b']):
            with self.assertRaises(SystemExit):
                cli.parse('--dev',args)
        with self.assertRaises(ValueError):
            cli.parse('--dev',['--adapter','../adapter'])

    def test_setup_preserves_legacy_address(self):
        (self.root/'infra/terraform.tfstate').touch()
        with self.assertRaises(ValueError):
            cli.parse('--setup',['--socks-ip',self.ep.ip])
        self.assertEqual(cli.parse('--setup',['--socks-ip',endpoint.LEGACY.ip]),
                         {'address':{'ip':endpoint.LEGACY.ip}})

    def test_wifi_security_is_explicit_and_scoped_to_network(self):
        args = ['--ssid',self.network['ssid'],'--wifi-password',self.network['password']]
        for action in ('--wifi','--dev','--setup-wifi','--setup'):
            with self.subTest(action=action):
                self.assertEqual(cli.parse(action,args),{'wifi':self.network})
                options = cli.parse(action,[*args,'--wifi-security','wpa2-ccmp'])
                self.assertEqual(options,{'wifi':dict(self.network,security='wpa2-ccmp')})
        with patch.object(cli,'secret') as secret:
            for action in ('--wifi','--dev','--setup'):
                with self.subTest(action=action),self.assertRaisesRegex(cli.InvalidOption,'--wifi-ssid'):
                    cli.parse(action,['--wifi-security=wpa2-ccmp'])
            with self.assertRaises(cli.InvalidOption):
                cli.parse('--setup-wifi',['--ssid','','--wifi-security=wpa2-ccmp'])
            secret.assert_not_called()

    def test_wifi_security_rejects_bad_modes_duplicates_and_other_commands(self):
        mode = ['--wifi-security','wpa2-ccmp']
        with patch.object(cli,'secret') as secret:
            for action, args in (
                    ('--wifi',['--ssid','NameHidden','--wifi-security','WPA2-CCMP']),
                    ('--dev',['--ssid','NameHidden','--wifi-security=private-value']),
                    ('--setup',['--ssid','NameHidden',*mode,'--wifi-security=wpa2-ccmp']),
                    ('--setup-wifi',mode),('--wifi',['--ssid','NameHidden','--wifi-security']),
                    ('--start',mode),('configure',mode),('--plan-infra',mode),('--review-infra',mode)):
                with self.subTest(action=action),contextlib.redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as failure:
                        cli.parse(action,args)
                    self.assertEqual(failure.exception.code,2)
                    for value in ('NameHidden','WPA2-CCMP','private-value','wpa2-ccmp'):
                        self.assertNotIn(value,err.getvalue())
            secret.assert_not_called()

    def test_bad_args_never_echo_secrets(self):
        for action,args in (('--setup-wifi',[]),('--wifi',['--ssid','a','--wifi-password','test-value','--ssid','b']),
                ('configure',['--socks-password','test-value','--socks-password-file','x']),
                ('--plan-infra',['--socks-password','test-value']),('--setup',['--unexpected=test-value'])):
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
                cli.parse(action,args)
            self.assertNotIn('test-value',err.getvalue())

    def test_private_store_binds_profile_and_rejects_loss(self):
        self.assertIsNone(socks_auth.load(self.ep))
        socks_auth.save(self.ep,self.auth)
        self.assertEqual(socks_auth.load(self.ep),self.auth)
        self.assertEqual(self.file.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.file.parent.stat().st_mode & 0o777,0o700)
        self.assertEqual((self.root/socks_auth.MARKER).read_bytes(),b'')
        with self.assertRaises(ValueError):
            socks_auth.load(endpoint.LEGACY)
        self.file.chmod(0o644)
        with self.assertRaises(ValueError):
            socks_auth.load(self.ep)
        self.file.unlink()
        with self.assertRaises(ValueError):
            socks_auth.load(self.ep)

    def test_failure_does_not_replace_working_auth(self):
        socks_auth.save(self.ep,self.auth)
        with self.assertRaises(RuntimeError):
            with socks_auth.staged(self.ep,dict(user='bob',password='new')):
                raise RuntimeError('failed to configure guest')
        self.assertEqual(socks_auth.load(self.ep),self.auth)
        self.assertEqual(list(self.file.parent.iterdir()),[self.file])
        self.file.parent.chmod(0o755)
        with self.assertRaises(ValueError):
            with socks_auth.staged(self.ep,self.auth):
                self.fail('deployed with unsafe storage')

    def test_wrong_command_refuses_secret_before_dispatch(self):
        self.fake_launcher()
        result = subprocess.run([self.root/'install.sh','--debug','--apply-infra','--wifi-password','sampleSECRET'],
                                capture_output=True,timeout=5)
        self.assertEqual(result.returncode,2)
        self.assertNotIn(b'sampleSECRET',result.stdout+result.stderr)
        log=(self.root/'build/logs/last-failed.log').read_bytes()
        self.assertIn(b'phase=cli',log)
        self.assertNotIn(b'sampleSECRET',log)
        self.assertNotIn(b'--wifi-password',log)

    def test_ssh_uses_stdin_and_fixed_reply(self):
        for code,out in ((0,b'NETVM_WIFI_OK\n'), (0,b'garbage'), (1,b'NETVM_WIFI_OK\n')):
            with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess(
                    [],code,stdout=out,stderr=self.network['password'].encode())) as ssh:
                if code or out==b'garbage':
                    with self.assertRaises(ValueError) as error:
                        access.wifi_request(['ssh'],self.network)
                    self.assertNotIn(self.network['password'],str(error.exception))
                else:
                    access.wifi_request(['ssh'],self.network)
                self.assertEqual(ssh.call_args.args[0],['ssh','-T',access.NET,'doas -n /usr/local/sbin/netvm-wifi'])
                self.assertEqual(json.loads(ssh.call_args.kwargs['input']),self.network)

    def fake_launcher(self):
        scripts = self.root/'scripts'
        scripts.mkdir()
        shutil.copy(ROOT/'install.sh',self.root)
        for name in ('cli_options','endpoint','socks_auth','netvm_wifi','firewall_os','locations','state_file'):
            shutil.copy(ROOT/'scripts'/(name+'.py'),scripts)
        logger = (ROOT/'scripts/run_log.py').read_text()
        (scripts/'run_log.py').write_text(logger.replace('return snapshot(log,phase)','return [], []'))
        return scripts

    def fake_setup_launcher(self):
        scripts = self.fake_launcher()
        launcher = self.root/'install.sh'
        (self.root/'infra/.terraform.lock.hcl').touch()
        (self.root/'infra/terraform.tfstate').write_text('{}')
        # Fake the platform and console checks only inside this disposable checkout.
        source = launcher.read_text().replace('$EUID != 0 && -t 0','1 == 1')
        source = source.replace('/etc/fedora-release','/dev/null').replace('/dev/kvm','/dev/null')
        source = source.replace('/run/netvm-gateway.enabled',str(self.root/'run-marker'))
        source = source.replace('/etc/netvm-gateway.enabled',str(self.root/'etc-marker'))
        launcher.write_text(source)
        # Restrict PATH to local stubs and the three tools needed by the dispatcher.
        for cmd in ('bash','dirname','python3'):
            (scripts/cmd).symlink_to(shutil.which(cmd))
        for name, body in [('sudo','''[[ ! -v NETVM_INPUT_FD && $1 == python3 && $2 == -I &&
    $3 == "$PATH/check_autostart.py" ]] || exit 98
shift 3
echo "check_autostart.py${1:+ $1}" >> "$CALLS"
exit "${AUTOSTART_RC:-0}"'''),
                           ('deploy_tools.sh','''[[ "$*" == --check-tools && ! -v NETVM_INPUT_FD ]] || exit 98
echo "$*" >> "$CALLS"
exit "${TOOLS_RC:-0}"'''),
                           ('uname','echo x86_64'),('tofu','exit 98'),('virsh','exit 98')]:
            stub = scripts/name
            stub.write_text('#!/bin/bash\n'+body+'\n')
            stub.chmod(0o700)
        (scripts/'first_setup.py').write_text("""
import os, sys
assert 'NETVM_INPUT_FD' not in os.environ
assert sys.argv[1:] in (['--start'],['--disable-freebsd-autostart'])
with open(os.environ['CALLS'],'a') as log:
    print('first_setup.py',sys.argv[1],file=log)
""")
        self.calls = self.root/'calls'
        return scripts

    def launch_setup(self,*args,script='install.sh',**extra):
        env = dict(PATH=str(self.root/'scripts'),HOME=str(self.root),CALLS=str(self.calls),**extra)
        return subprocess.run([self.root/script,*args],env=env,capture_output=True,timeout=10)

    def test_start_requires_tools_without_installing_packages(self):
        self.fake_setup_launcher()
        result = self.launch_setup('--debug','--start',TOOLS_RC='43')
        self.assertEqual(result.returncode,43,result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(),['check_autostart.py','--check-tools'])
        self.calls.unlink()
        result = self.launch_setup('--start')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(),
                         ['check_autostart.py','--check-tools','first_setup.py --start'])

    def test_migration_requires_only_its_own_tools_and_allows_existing_freebsd(self):
        scripts = self.fake_setup_launcher()
        (scripts/'uname').unlink()
        (scripts/'deploy_tools.sh').unlink()
        (self.root/'infra/.terraform.lock.hcl').unlink()
        action = '--disable-freebsd-autostart'
        for cmd in ('sudo','python3','tofu','virsh'):
            with self.subTest(cmd=cmd):
                (scripts/cmd).rename(scripts/'hidden')
                result = self.launch_setup(action)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(cmd.encode(),result.stderr)
                self.assertFalse(self.calls.exists())
                (scripts/'hidden').rename(scripts/cmd)
        result = self.launch_setup('--debug',action)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(),
                         ['check_autostart.py --allow-existing-freebsd','first_setup.py '+action])

    def test_start_and_migration_refuse_options_remote_sessions_and_missing_state(self):
        self.fake_setup_launcher()
        for action in ('--start','--disable-freebsd-autostart'):
            for args in (['--wifi-ssid','private-value'],['--socks-password','private-value'],
                         ['--adapter','private-value'],['private-value']):
                result = self.launch_setup('--debug',action,*args)
                self.assertEqual(result.returncode,2)
                self.assertNotIn(b'private-value',result.stderr+result.stdout)
            for fd in ('0','','99'):
                self.assertEqual(self.launch_setup(action,NETVM_INPUT_FD=fd).returncode,2)
            self.assertEqual(self.launch_setup(action,SSH_CONNECTION='remote').returncode,2)
        (self.root/'infra/terraform.tfstate').unlink()
        for action in ('--start','--disable-freebsd-autostart'):
            self.assertEqual(self.launch_setup(action).returncode,1)
        self.assertFalse(self.calls.exists())

    def test_autostart_check_must_succeed_before_setup_or_start(self):
        scripts = self.fake_setup_launcher()
        (scripts/'dnf').symlink_to(scripts/'virsh')
        for args in (['--start'],['--dev'],['--setup'],['--setup-wifi','--ssid','name','--wifi-password','samplePW'],
                     ['--disable-freebsd-autostart']):
            with self.subTest(action=args[0]):
                result = self.launch_setup(*args,AUTOSTART_RC='41')
                self.assertEqual(result.returncode,41,result.stderr)
                flag = ' --allow-existing-freebsd' if args[0]=='--disable-freebsd-autostart' else ''
                self.assertEqual(self.calls.read_text().splitlines(),['check_autostart.py'+flag])
                self.calls.unlink()

    def test_start_stack_wrapper_dispatches_only_without_arguments(self):
        scripts = self.fake_setup_launcher()
        script = 'scripts/start_stack.sh'
        shutil.copy(ROOT/script,scripts)
        for args in (['--start'],['--checked'],['--checked','extra'],['--wifi-password','private-value']):
            result = self.launch_setup(*args,script=script)
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertNotIn(b'private-value',result.stderr+result.stdout)
        self.assertFalse(self.calls.exists())
        result = self.launch_setup(script=script)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(),
                         ['check_autostart.py','--check-tools','first_setup.py --start'])

    def test_dev_launcher_checks_only_and_passes_secrets_once(self):
        scripts = self.fake_setup_launcher()
        (scripts/'first_setup.py').write_text("""
import cli_options, sys
assert sys.argv[1:]==['--dev']
opts=cli_options.consume()
assert opts['wifi']==dict(ssid='NameHidden',password='private-wifi-value')
assert opts['auth']==dict(user='someone',password='private-socks-value')
assert opts['adapter']=='1234:abcd' and not cli_options.consume()
print('dev-handoff-ok')
""")
        result = self.launch_setup('--debug','--dev','--adapter','1234:abcd',
                                   '--wifi-ssid','NameHidden','--wifi-password','private-wifi-value',
                                   '--socks-user','someone','--socks-password','private-socks-value')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(),['check_autostart.py','--check-tools'])
        self.assertIn(b'dev-handoff-ok',result.stdout)
        journal = (self.root/'build/logs/latest.log').read_bytes()
        self.assertIn(b'install.sh --dev',journal)
        for value in (b'NameHidden',b'private-wifi-value',b'private-socks-value',b'someone'):
            self.assertNotIn(value,journal+result.stdout+result.stderr)

    def test_configure_launcher_removes_credential_channel_before_status(self):
        scripts = self.fake_launcher()
        shutil.copy(ROOT/'scripts/configure_gateway.sh',scripts)
        (scripts/'ssh_access.py').write_text("""
import cli_options, sys
assert sys.argv[1:]==['configure']
assert cli_options.consume()['auth']=={'user':'someone','password':'private-test-password'}
""")
        status = scripts/'status_audit.sh'
        status.write_text('#!/bin/bash\nset -eu\n[[ -z ${NETVM_INPUT_FD:-} ]]\necho checked\n')
        status.chmod(0o700)
        r = subprocess.run([scripts/'configure_gateway.sh','--socks-user','someone',
                            '--socks-password','private-test-password'],capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn(b'checked',r.stdout)
        output = r.stdout+r.stderr+next((self.root/'build/logs').glob('*.log')).read_bytes()
        self.assertNotIn(b'private-test-password',output)

    def test_real_launcher_debug_and_journal(self):
        # Use the actual dispatcher and journal with a local sink instead of SSH.
        scripts = self.fake_launcher()
        (scripts/'ssh_access.py').write_text("""
import cli_options, os, sys
from pathlib import Path
data=cli_options.consume()
assert cli_options.consume()=={}
assert sys.argv[1:]==['wifi']
assert data['wifi']['password']=='wifi-pass-2026'
assert data['wifi']['security']=='wpa2-ccmp'
for item in data['wifi'].values():
    for process in ('self',str(os.getppid())):
        for name in ('cmdline','environ'):
            assert item.encode() not in (Path('/proc')/process/name).read_bytes()
print('handoff-ok')
""")
        r = subprocess.run([self.root/'install.sh','--debug','--wifi','--wifi-security','wpa2-ccmp',
                            '--ssid',self.network['ssid'],
                            '--wifi-password',self.network['password']],capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn(b'handoff-ok',r.stdout)
        output = r.stdout+r.stderr+next((self.root/'build/logs').glob('*.log')).read_bytes()
        for value in (*self.network.values(),'wpa2-ccmp'):
            self.assertNotIn(value.encode(),output)

    def test_cli_failure_has_private_journal_before_ssh(self):
        self.fake_launcher()
        for args in (['--wifi','--ssid','NameHidden','--wifi-password','Bad123'],
                     ['--wifi','--ssid','NameHidden','--wifi-security','Bad123','--wifi-password','Bad123'],
                     ['--setup','--wifi-security','wpa2-ccmp','--wifi-password','Bad123'],
                     ['--dev','--adapter','1234:abcd','--wifi-ssid','NameHidden','--wifi-password','Bad123'],
                     ['--setup-wifi','--wifi-password','Bad123'],
                     ['--setup','--socks-user','someone','--socks-password-file','Bad123'],
                     ['--setup','--socks-ip','Bad123']):
            result = subprocess.run([self.root/'install.sh','--debug',*args],capture_output=True,timeout=5)
            self.assertNotEqual(result.returncode,0)
            log=(self.root/'build/logs/last-failed.log').read_bytes()
            self.assertIn(b'phase=cli',log)
            self.assertIn(f'END rc={result.returncode}'.encode(),log)
            self.assertNotIn(b'BEFORE',log)
            for value in (b'NameHidden',b'Bad123',b'someone'):
                self.assertNotIn(value,log+result.stdout+result.stderr)
