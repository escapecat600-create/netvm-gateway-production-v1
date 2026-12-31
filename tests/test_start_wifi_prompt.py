"""One local prompt on a confirmed saved-network failure. No real SSH or Wi-Fi."""
import getpass
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
import subprocess as sp
import sys
import unittest
from unittest.mock import patch,call

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import cli_options as cli
import setup_wifi as setup
import ssh_access as access


class StartWifi(unittest.TestCase):
    def setUp(self):
        self.out=self.enterContext(redirect_stdout(StringIO()))
        self.enterContext(redirect_stderr(self.out))
        self.enterContext(patch.object(cli.sys.stdin,'isatty',return_value=True))
        self.enterContext(patch.dict(cli.os.environ,SSH_CONNECTION=''))
        self.name='-новая точка '
        self.pwd='never-show-pass'
        self.ssid=self.enterContext(patch('builtins.input',return_value=self.name))
        self.password=self.enterContext(patch.object(cli.getpass,'getpass',return_value=self.pwd))
        self.check=self.enterContext(patch.object(setup,'routes'))
        self.guests={'sys-net':'net','sys-firewall':'fw'}
        self.saved=access.SavedWifiUnavailable('association')

    def test_exact_status_failures_only(self):
        for error,code,stdout,prompt in [
            (b'Wi-Fi association not confirmed\n',1,b'',True),
            (b'No saved Wi-Fi profile\n',1,b'',True),
            (b'Wi-Fi association not confirmed\n',255,b'',False),
            (b'Wi-Fi association not confirmed\n',1,b'bad',False),
            (b'Wi-Fi association not confirmed\nextra',1,b'',False),
            (b'DHCP lease missing\n',1,b'',False),
            (b'Active Wi-Fi profile mismatch\n',1,b'',False)]:
            with self.subTest(error=error,code=code,stdout=stdout),patch.object(
                    access.subprocess,'run',return_value=sp.CompletedProcess([],code,stdout,error)),patch.object(
                    access.time,'monotonic',side_effect=[0,44,44,44]):
                with self.assertRaises(ValueError) as caught:
                    access.wifi_request(['ssh'],wait_saved=True)
                self.assertEqual(isinstance(caught.exception,access.SavedWifiUnavailable),prompt)

    def test_new_location_single_apply_after_recheck(self):
        with patch.object(access,'main',side_effect=[self.saved,None]) as action:
            setup.connect_wifi(self.guests,None,{},prompt_adapter=True)
        self.assertEqual(self.check.call_args_list,[call({}),call({})])
        self.assertEqual(action.call_args_list,[call(['wifi'],wait_radio=True,options={'wifi':None},
            expected=self.guests,prompt_adapter=True),call(['wifi'],options={
            'wifi':dict(ssid=self.name,password=self.pwd)},expected=self.guests)])
        self.password.assert_called_once()
        self.assertNotIn(self.name,self.out.getvalue())
        self.assertNotIn(self.pwd,self.out.getvalue())

    def test_cancel_invalid_and_unavailable_hidden_input(self):
        for name,exc in [('',None),('x'*33,None),('local',getpass.GetPassWarning()),('local',EOFError())]:
            self.ssid.return_value=name
            self.password.side_effect=exc
            with self.subTest(name=name),patch.object(access,'main',side_effect=self.saved) as action:
                with self.assertRaises(ValueError):
                    setup.connect_wifi(self.guests,None,{},prompt_adapter=False)
                action.assert_called_once()

    def test_no_prompt_on_success_failure_or_existing_input(self):
        for error,network in ((None,None),(ValueError('ssh'),None),(self.saved,{'ssid':'test'})):
            with patch.object(access,'main',side_effect=error) as action:
                if error:
                    with self.assertRaises(ValueError):
                        setup.connect_wifi(self.guests,network,{},prompt_adapter=False)
                else:
                    setup.connect_wifi(self.guests,network,{},prompt_adapter=False)
                action.assert_called_once()
        self.ssid.assert_not_called()
        self.password.assert_not_called()

    def test_no_retry_after_failed_change_or_drift(self):
        for drift in (False,True):
            self.check.side_effect=[None,ValueError('routes') if drift else None]
            with patch.object(access,'main',side_effect=[self.saved,ValueError('apply')]) as action:
                with self.assertRaisesRegex(ValueError,'routes' if drift else 'apply'):
                    setup.connect_wifi(self.guests,None,{},prompt_adapter=False)
                self.assertEqual(action.call_count,1 if drift else 2)
