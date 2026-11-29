"""UDP switch: rendered rules, atomic enable/disable with restore, and proxy changes with UDP on."""
import json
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

PROXY = {'host': '198.51.100.10', 'port': 1080, 'username': 'u', 'password': 'p'}
UDP_ON = {'enabled': True, 'quic': False, 'relays': ['198.51.100.10', '198.51.100.20']}


class Rendering(unittest.TestCase):
    def test_xray_rules_keep_panel_edits_and_toggle_back(self):
        base = vpn.xray_config('vpn.example.com', 'K', ['00'])
        base['routing']['rules'].insert(2, {'type': 'field', 'domain': ['geosite:category-ads'], 'outboundTag': 'BLOCK'})
        enabled = vpn.apply_udp_routing(json.loads(json.dumps(base)), UDP_ON)
        tail = [(r.get('network'), r.get('port'), r['outboundTag']) for r in enabled['routing']['rules'][-3:]]
        self.assertEqual(tail, [('udp', '443', 'BLOCK'), ('udp', None, 'ISP'), ('tcp', None, 'ISP')])
        self.assertIn({'type': 'field', 'domain': ['geosite:category-ads'], 'outboundTag': 'BLOCK'},
                      enabled['routing']['rules'])
        self.assertEqual(vpn.apply_udp_routing(json.loads(json.dumps(enabled)), UDP_ON), enabled)
        self.assertEqual(vpn.apply_udp_routing(enabled, {'enabled': False}), base)

    def test_quic_switch(self):
        quic = vpn.xray_udp_rules(dict(UDP_ON, quic=True))
        self.assertEqual(quic, [{'type': 'field', 'network': 'udp', 'outboundTag': 'ISP'}])
        rules = vpn.sing_config(PROXY, UDP_ON)['route']['rules']
        self.assertIn({'network': 'udp', 'action': 'reject', 'port': 443}, rules)
        self.assertNotIn({'network': 'udp', 'action': 'reject'}, rules)
        self.assertIn({'network': 'udp', 'action': 'reject'}, vpn.sing_config(PROXY)['route']['rules'])

    def test_firewall_allows_only_gateway_udp_to_relays(self):
        config = {'uid': 999, 'proxy': PROXY, 'ssh_ports': [22], 'dhcp_servers': [], 'udp': UDP_ON}
        rules = vpn.firewall_config(config)
        self.assertIn('meta skuid 999 ip daddr { 198.51.100.10, 198.51.100.20 } meta l4proto udp accept', rules)
        vpn.call(['nft', '-c', '-f', '-'], input=rules.encode())
        self.assertNotIn('l4proto udp accept', vpn.firewall_config(dict(config, udp={'enabled': False})))


class Switch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.paths = patch.multiple(vpn, STATE=root / 'state', CONF=root / 'conf', DATA=root / 'data', BASE=root / 'base',
                                    RUNTIME=root / 'conf/runtime.json', MANIFEST=root / 'state/transaction.json')
        self.paths.start()
        vpn.dump(vpn.MANIFEST, {'status': 'committed'})
        self.runtime = {'domain': 'vpn.example.com', 'uid': 999, 'proxy': PROXY, 'expected_exit': '203.0.113.7',
                        'ssh_ports': [22], 'dhcp_servers': []}
        vpn.dump(vpn.RUNTIME, self.runtime)
        vpn.dump(vpn.CONF / 'sing-box.json', vpn.gateway_config(self.runtime), mode=0o640)
        self.xray = vpn.xray_config('vpn.example.com', 'K', ['00'])
        vpn.dump(vpn.DATA / 'xray_config.json', self.xray)
        vpn.write(vpn.BASE / 'compose.json', vpn.compose_config(vpn.MARZBAN_IMAGE, {}, '/usr/local/lib/isp-vpn/xray-x'))
        self.events = []
        self.patches = [
            patch.object(management, 'udp_probe', return_value={'relay': '198.51.100.20', 'udp_exit': '203.0.113.9'}),
            patch.object(management, 'login', return_value=({'vpn_user': 'u'}, 't')),
            patch.object(management, 'wait_login', return_value=({'vpn_user': 'u'}, 't')),
            patch.object(management.pwd, 'getpwnam', return_value=SimpleNamespace(pw_gid=os.getgid())),
            patch.object(vpn, 'api', return_value={'proxies': {'vless': {'id': 'x'}}}),
            patch.object(vpn, 'call', return_value=subprocess.CompletedProcess([], 0, b'', b'')),
            patch.object(vpn, 'firewall_apply', side_effect=lambda: self.events.append(
                'firewall:' + str(bool((vpn.load(vpn.RUNTIME).get('udp') or {}).get('enabled'))))),
            patch.object(vpn, 'systemd', side_effect=lambda *a, **k: self.events.append(a[-1])),
        ]
        for item in self.patches:
            item.start()
        self.tested = patch.object(vpn, 'test_xray')
        self.test_xray = self.tested.start()

    def tearDown(self):
        self.tested.stop()
        for item in reversed(self.patches):
            item.stop()
        self.paths.stop()
        self.temp.cleanup()

    def test_enable_then_disable(self):
        with patch.object(vpn, 'verify', return_value={}) as verified:
            management.udp_set(vpn, True)
            self.assertTrue(verified.call_args.args[0]['udp']['enabled'])
        runtime = vpn.load(vpn.RUNTIME)
        self.assertEqual(runtime['udp'], {'enabled': True, 'quic': False, 'relays': ['198.51.100.10', '198.51.100.20']})
        self.assertIn({'network': 'udp', 'action': 'reject', 'port': 443},
                      vpn.load(vpn.CONF / 'sing-box.json')['route']['rules'])
        self.assertIn({'type': 'field', 'network': 'udp', 'outboundTag': 'ISP'},
                      vpn.load(vpn.DATA / 'xray_config.json')['routing']['rules'])
        self.assertEqual(self.test_xray.call_args.args[1], Path('/usr/local/lib/isp-vpn/xray-x'))
        self.assertEqual(self.events, ['firewall:True', 'isp-vpn-egress', 'isp-vpn-marzban'])
        with patch.object(vpn, 'verify', return_value={}):
            management.udp_set(vpn, False)
        self.assertEqual(vpn.load(vpn.RUNTIME)['udp'], {'enabled': False})
        self.assertEqual(vpn.load(vpn.DATA / 'xray_config.json'), self.xray)

    def test_failed_verification_restores_everything(self):
        before = {path: path.read_bytes() for path in (vpn.RUNTIME, vpn.CONF / 'sing-box.json', vpn.DATA / 'xray_config.json')}
        with patch.object(vpn, 'verify', side_effect=vpn.Failure('UDP through the ISP gets no replies')):
            with self.assertRaises(vpn.Failure):
                management.udp_set(vpn, True)
        for path, data in before.items():
            self.assertEqual(path.read_bytes(), data, path)
        self.assertEqual(self.events[-3:], ['firewall:False', 'isp-vpn-egress', 'isp-vpn-marzban'])

    def test_unsupported_proxy_changes_nothing(self):
        before = vpn.RUNTIME.read_bytes()
        with patch.object(management, 'udp_probe', side_effect=vpn.Failure('UDP is NOT supported')):
            with self.assertRaises(vpn.Failure):
                management.udp_set(vpn, True)
        self.assertEqual(vpn.RUNTIME.read_bytes(), before)
        self.assertEqual(self.events, [])


class ProxyChange(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.paths = patch.multiple(vpn, STATE=root / 'state', CONF=root / 'conf', RUNTIME=root / 'conf/runtime.json')
        self.paths.start()
        vpn.STATE.mkdir()
        self.old = {'proxy': PROXY, 'uid': 999, 'expected_exit': '203.0.113.7', 'udp': dict(UDP_ON)}
        vpn.dump(vpn.RUNTIME, self.old)
        self.new_proxy = {'host': '192.0.2.50', 'port': 1081, 'username': 'n', 'password': 'q'}
        self.patches = [
            patch.object(vpn, 'parse_proxy', return_value=self.new_proxy),
            patch.object(vpn, 'probe', return_value={'exit_ip': '192.0.2.99'}),
            patch.object(vpn, 'call', return_value=subprocess.CompletedProcess([], 0, b'', b'')),
            patch.object(vpn, 'text', return_value=''),
            patch.object(vpn, 'firewall_apply'),
            patch.object(vpn, 'systemd'),
            patch.object(vpn, 'curl_ip', return_value='192.0.2.99'),
            patch.object(management.pwd, 'getpwnam', return_value=SimpleNamespace(pw_gid=os.getgid())),
            patch.object(management.time, 'sleep'),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.paths.stop()
        self.temp.cleanup()

    def test_udp_follows_the_new_proxy(self):
        with patch.object(management, 'udp_probe', return_value={'relay': '192.0.2.51', 'udp_exit': None}):
            management.proxy_command(vpn, SimpleNamespace(action='set', file='new'))
        runtime = vpn.load(vpn.RUNTIME)
        self.assertEqual(runtime['udp']['relays'], ['192.0.2.50', '192.0.2.51'])
        self.assertIn({'network': 'udp', 'action': 'reject', 'port': 443},
                      vpn.load(vpn.CONF / 'sing-box.json')['route']['rules'])
        management.proxy_command(vpn, SimpleNamespace(action='undo'))
        self.assertEqual(vpn.load(vpn.RUNTIME), self.old)

    def test_new_proxy_without_udp_is_refused(self):
        with patch.object(management, 'udp_probe', side_effect=vpn.Failure('UDP is NOT supported by the ISP proxy')):
            with self.assertRaises(vpn.Failure) as raised:
                management.proxy_command(vpn, SimpleNamespace(action='set', file='new'))
        self.assertIn('udp disable', str(raised.exception))
        self.assertEqual(vpn.load(vpn.RUNTIME), self.old)


if __name__ == '__main__':
    unittest.main()
