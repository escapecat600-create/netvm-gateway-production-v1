from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import test_stack as lab


class Stack(unittest.TestCase):
    def test_only_private_links(self):
        net, fw, lan = lab.commands(7, 9, 11, 13)
        for args, expected in ((net, ['socket,id=isolated,fd=7']),
                               (fw, ['socket,id=n0,fd=11', 'socket,id=n1,fd=9']),
                               (lan, ['socket,id=isolated,fd=13'])):
            self.assertIn('-nodefaults', args)
            self.assertEqual([args[i+1] for i, x in enumerate(args) if x == '-netdev'], expected)
            self.assertTrue(all(not arg.startswith(('vfio-', 'tap,', 'user,')) for arg in args))

    def test_all_guests_required(self):
        server = [b'STACK_SSH_ONLY', b'STACK_NFT', b'STACK_ISOLATED', b'STACK_READY', b'STACK_DNS', b'STACK_RECEIVED']
        fw = [b'LAB_START', b'LAB_PF', b'LAB_SSH_PORT', b'LAB_SSH_CLI',
              b'LAB_READY', b'LAB_PF_BLOCK', b'LAB_EXIT_0', b'LAB_DONE']
        client = [b'LAN_REACHABLE', b'LAN_DIRECT_BLOCKED', b'LAN_SOURCE_BLOCKED', b'LAN_CONNECT', b'LAN_DONE']
        groups = [server, fw, client]
        lab.verify(*groups)
        for i, group in enumerate(groups):
            for bad in [group*2, group[::-1], group+[b'LAB_EXIT_1']] + [
                    group[:j]+group[j+1:] for j in range(len(group))]:
                with self.subTest(guest=i, bad=bad), self.assertRaises(ValueError):
                    lab.verify(*groups[:i], bad, *groups[i+1:])

    def test_ephemeral_ssh_pin(self):
        script = '\n'.join(line for line in (ROOT/'scripts/stack_client.sh').read_text().splitlines() if not line.lstrip().startswith('#'))
        self.assertIn('StrictHostKeyChecking=yes', script)
        self.assertIn('UserKnownHostsFile=/mnt/test/known_hosts', script)
        # DEPRECATED self.assertIn('127.0.0.1:8080:10.137.1.1:8080', script)
        self.assertNotIn('8080', script)
        self.assertNotIn(' -L ',script)
        self.assertIn('test -x /usr/local/sbin/netvm-wifi',script)
        self.assertIn('LAB_SSH_CLI',script)
        self.assertNotIn('ifconfig lo0', script)

    def test_shell(self):
        for name in ('stack_client', 'stack_lan', 'stack_endpoint', 'test_openrc', 'test_alpine'):
            subprocess.run(['bash','-n',ROOT/'scripts'/(name+'.sh')],check=True)

    def test_dns_required(self):
        import stack_server as server
        cfg = lab.proxy.config(lab_dns=True)
        self.assertIn('nserver 192.0.2.10', cfg.splitlines())
        self.assertNotIn('nsrecord', cfg)
        header = bytes.fromhex('1234 0100 0001 0000 0000 0000')
        reply = server.answer(header+server.QUESTION)
        self.assertEqual(reply[:6], bytes.fromhex('1234 8180 0001'))
        self.assertEqual(reply[-4:], bytes([192,0,2,10]))
        for data in (b'', header, header+server.QUESTION.replace(b'lab',b'bad')):
            with self.assertRaises(ValueError):
                server.answer(data)

    def test_untranslated_sources_rejected(self):
        import stack_server as server
        from unittest.mock import MagicMock, patch
        for udp, tcp in [('10.137.1.2','192.0.2.1'), ('192.0.2.1','10.137.1.2')]:
            dns, listener, peer = MagicMock(), MagicMock(), MagicMock()
            request = bytes.fromhex('1234 0100 0001 0000 0000 0000') + server.QUESTION
            dns.__enter__.return_value.recvfrom.return_value = (request, (udp, 42000))
            listener.__enter__.return_value.accept.return_value = (peer, (tcp, 43000))
            with patch.object(server.socket, 'socket', side_effect=[dns,listener]), self.assertRaisesRegex(ValueError,'source'):
                server.serve('192.0.2.1')
            peer.sendall.assert_not_called()

    def test_guest_network_rejects_inventory_drift(self):
        values = lab.guest_image.inventory()
        lab.guest_image.network(values)
        with self.assertRaises(ValueError):
            lab.guest_image.network(dict(values, upstream_gw='10.137.1.99'))

    def test_common_lan_endpoint_and_drift_before_boot(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        values = dict(lab.guest_image.inventory(),lan_ip='10.137.0.254',ansible_host='10.137.0.254',socks_port=1025)
        with patch.object(lab.guest_image,'inventory',return_value=values), \
                patch.object(lab.proxy,'stage',return_value=['proxy.cfg']) as stage, \
                patch.object(lab.guest_image,'prepare') as seed:
            for wrong in ('10.137.0.254 1026 10.137.0.3\n','10.137.0.1 1025 10.137.0.3\n'):
                (work/'endpoint').write_text(wrong)
                with self.assertRaisesRegex(ValueError,'SOCKS'):
                    lab.prepare_gateway(work)
            stage.assert_not_called()
            seed.assert_not_called()
            (work/'endpoint').write_text('10.137.0.254 1025 10.137.0.3\n')
            lab.prepare_gateway(work)
        self.assertIn('socks -p1025 -i10.137.0.254 -e10.137.1.2',stage.call_args.args[1])
        self.assertIn('endpoint',seed.call_args.args[2])
        self.assertEqual(seed.call_args.kwargs['values'], values)
        rules = (work/'pf.conf').read_text()
        self.assertIn('lan_ip  = "10.137.0.254"', rules)
        self.assertIn('socks_port = "1025"', rules)
        self.assertEqual(values['upstream_dns'],'9.9.9.9')

    def test_guest_failure_cleanup(self):
        from unittest.mock import patch, MagicMock
        link = MagicMock()
        with patch.object(lab.subprocess, 'Popen') as launch:
            vm = launch.return_value.__enter__.return_value
            vm.poll.return_value = None
            vm.wait.side_effect = [subprocess.TimeoutExpired('qemu', 10), 0]
            with self.assertRaises(subprocess.TimeoutExpired):
                with lab.guest(ROOT, ['qemu'], link):
                    raise RuntimeError('guest failed')
            link.close.assert_called_once()
            vm.terminate.assert_called_once()
            vm.kill.assert_called_once()
            self.assertEqual(vm.wait.call_count, 2)

    def test_guest_output_cannot_reach_journal(self):
        from contextlib import redirect_stdout
        import io
        with redirect_stdout(io.StringIO()) as out:
            lab.progress(Path('console'),[b'LAB_START', b'private data', b'LAB_UNKNOWN_PRIVATE'])
        self.assertIn('LAB_START',out.getvalue())
        self.assertNotIn('private',out.getvalue().lower())
