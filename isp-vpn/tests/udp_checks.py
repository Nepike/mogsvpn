"""UDP policy rendering: per exit in sing-box, Xray and the firewall (switching: management_checks)."""
import json
import sys
import unittest
sys.path.insert(0, '/src')
import isp_vpn as vpn

MAIN = {'host': '198.51.100.10', 'port': 1080, 'username': 'u', 'password': 'p'}
DE = {'host': '192.0.2.50', 'port': 1080, 'username': 'd', 'password': 'q'}


def runtime(enabled=True, quic=False, default='main'):
    config = {'domain': 'vpn.example.com', 'uid': 999, 'ssh_ports': [22], 'dhcp_servers': [], 'default': default,
              'client_udp': {'enabled': enabled, 'quic': quic},
              'exits': {'main': {'proxy': MAIN, 'expected_exit': '203.0.113.7',
                                 'udp_relays': ['198.51.100.10', '198.51.100.20']},
                        'de': {'proxy': DE, 'expected_exit': '192.0.2.99'}}}
    for name in ('main', 'de'):
        vpn.assign_ports(config, name)
    return config


class Rendering(unittest.TestCase):
    def test_xray_rules_keep_panel_edits_and_toggle_back(self):
        base = vpn.xray_config('vpn.example.com', 'K', ['00'])
        base['routing']['rules'].insert(2, {'type': 'field', 'domain': ['geosite:category-ads'], 'outboundTag': 'BLOCK'})
        enabled = vpn.apply_udp_routing(json.loads(json.dumps(base)), {'enabled': True, 'quic': False})
        tail = [(r.get('network'), r.get('port'), r['outboundTag']) for r in enabled['routing']['rules'][-3:]]
        self.assertEqual(tail, [('udp', '443', 'BLOCK'), ('udp', None, 'ISP'), ('tcp', None, 'ISP')])
        self.assertIn({'type': 'field', 'domain': ['geosite:category-ads'], 'outboundTag': 'BLOCK'},
                      enabled['routing']['rules'])
        self.assertEqual(vpn.apply_udp_routing(json.loads(json.dumps(enabled)), {'enabled': True}), enabled)
        self.assertEqual(vpn.apply_udp_routing(enabled, {'enabled': False}), base)

    def test_quic_switch(self):
        quic = vpn.xray_udp_rules({'enabled': True, 'quic': True})
        self.assertEqual(quic, [{'type': 'field', 'network': 'udp', 'outboundTag': 'ISP'}])
        rules = vpn.gateway_config(runtime())['route']['rules']
        self.assertIn({'network': 'udp', 'action': 'reject', 'port': 443}, rules)
        self.assertIn({'network': 'udp', 'action': 'reject', 'port': 443, 'inbound': ['exit-main']}, rules)
        self.assertNotIn({'network': 'udp', 'action': 'reject', 'port': 443, 'inbound': ['exit-de']}, rules)
        quic_rules = vpn.gateway_config(runtime(quic=True))['route']['rules']
        self.assertFalse([r for r in quic_rules if r.get('port') == 443])

    def test_exit_without_udp_blocks_it_everywhere(self):
        config = runtime()
        rules = vpn.gateway_config(config)['route']['rules']
        self.assertIn({'network': 'udp', 'action': 'reject', 'inbound': ['exit-de']}, rules)
        # DNS hijacking comes first: a UDP-less exit still resolves names.
        self.assertLess(rules.index({'port': 53, 'action': 'hijack-dns'}),
                        rules.index({'network': 'udp', 'action': 'reject', 'inbound': ['exit-de']}))
        xray = vpn.apply_exits(vpn.xray_config('vpn.example.com', 'K', ['00']), config)
        de = [r for r in xray['routing']['rules'] if r.get('inboundTag') == ['exit-de']]
        self.assertEqual([r['outboundTag'] for r in de], ['ISP-de', 'BLOCK', 'BLOCK', 'ISP-de'])
        self.assertEqual(de[0]['port'], 53)
        self.assertEqual(de[2]['network'], 'udp')
        # Port 443 follows the default exit's UDP support.
        self.assertIn({'type': 'field', 'network': 'udp', 'outboundTag': 'ISP'}, xray['routing']['rules'])
        moved = vpn.apply_exits(xray, runtime(default='de'))
        self.assertNotIn({'type': 'field', 'network': 'udp', 'outboundTag': 'ISP'}, moved['routing']['rules'])
        self.assertIn({'type': 'field', 'network': 'udp', 'outboundTag': 'BLOCK'}, moved['routing']['rules'])

    def test_firewall_allows_only_gateway_udp_to_relays(self):
        rules = vpn.firewall_config(runtime())
        self.assertIn('meta skuid 999 ip daddr { 198.51.100.10, 198.51.100.20 } meta l4proto udp accept', rules)
        self.assertIn('meta skuid 999 ip daddr . tcp dport { 192.0.2.50 . 1080, 198.51.100.10 . 1080 } accept',
                      rules)
        vpn.call(['nft', '-c', '-f', '-'], input=rules.encode())
        self.assertNotIn('l4proto udp accept', vpn.firewall_config(runtime(enabled=False)))


if __name__ == '__main__':
    unittest.main()
