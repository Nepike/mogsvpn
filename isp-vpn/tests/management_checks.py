"""Regression checks for atomic proxy switching and fail-closed recovery."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.path.insert(0, '/src')
import isp_vpn as vpn
import management


class ProxySwitch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.paths = patch.multiple(vpn, STATE=root / 'state', CONF=root / 'conf',
                                    RUNTIME=root / 'conf/runtime.json')
        self.paths.start()
        vpn.STATE.mkdir()
        self.old = {'proxy': {'host':'8.8.8.8','port':1080,'username':'old','password':'old-pass'},
                    'uid':999, 'expected_exit':'8.8.4.4'}
        self.new = {'host':'1.1.1.1','port':1081,'username':'new','password':'new-pass'}
        vpn.dump(vpn.RUNTIME, self.old)
        self.rules = []
        self.events = []
        self.patches = [
            patch.object(vpn, 'parse_proxy', return_value=self.new),
            patch.object(vpn, 'probe', return_value={'exit_ip':'1.0.0.1'}),
            patch.object(vpn, 'call', side_effect=self.call),
            patch.object(vpn, 'text', return_value='comment "unused" # handle 77'),
            patch.object(vpn, 'firewall_apply', side_effect=self.firewall),
            patch.object(vpn, 'systemd', side_effect=lambda *a, **k: self.events.append('restart')),
            patch.object(management.pwd, 'getpwnam', return_value=SimpleNamespace(pw_gid=os.getgid())),
            patch.object(management.time, 'sleep')
        ]
        for p in self.patches: p.start()

    def tearDown(self):
        for p in reversed(self.patches): p.stop()
        self.paths.stop()
        self.temp.cleanup()

    def call(self, args, **kwargs):
        if args[:3] == ['nft','-f','-']:
            self.rules.append(kwargs['input'].decode())
        return subprocess.CompletedProcess(args,0,b'',b'')

    def firewall(self):
        self.events.append(vpn.load(vpn.RUNTIME)['proxy']['host'])

    def test_success_and_explicit_undo(self):
        with patch.object(vpn, 'curl_ip', return_value='1.0.0.1'):
            management.proxy_command(vpn, SimpleNamespace(action='set',file='test-file'))
        self.assertEqual(vpn.load(vpn.RUNTIME)['proxy'], self.new)
        self.assertEqual(vpn.load(vpn.CONF/'sing-box.json')['outbounds'][0]['server'], '1.1.1.1')
        self.assertEqual(vpn.load(vpn.STATE/'proxy-change.json')['status'], 'committed')
        self.assertIn('meta skuid 999 ip daddr 1.1.1.1 tcp dport 1081', self.rules[0])
        management.proxy_command(vpn, SimpleNamespace(action='undo'))
        self.assertEqual(vpn.load(vpn.RUNTIME), self.old)
        self.assertEqual(self.events, ['1.1.1.1','restart','8.8.8.8','restart'])

    def test_failed_egress_restores_all_persistent_settings(self):
        with patch.object(vpn, 'curl_ip', return_value='9.9.9.9'):
            with self.assertRaises(vpn.Failure):
                management.proxy_command(vpn, SimpleNamespace(action='set',file='test-file'))
        self.assertEqual(vpn.load(vpn.RUNTIME), self.old)
        self.assertEqual(vpn.load(vpn.CONF/'sing-box.json')['outbounds'][0]['server'], '8.8.8.8')
        self.assertEqual(vpn.load(vpn.STATE/'proxy-change.json')['status'], 'failed-restored')

    def test_pending_change_requires_recovery(self):
        vpn.dump(vpn.STATE/'proxy-change.json', {'status':'pending','old_runtime':self.old})
        with self.assertRaises(vpn.Failure):
            management.proxy_command(vpn, SimpleNamespace(action='set',file='test-file'))
        self.assertEqual(self.rules, [])
        management.proxy_command(vpn, SimpleNamespace(action='undo'))
        self.assertEqual(vpn.load(vpn.RUNTIME), self.old)


if __name__ == '__main__':
    unittest.main()
