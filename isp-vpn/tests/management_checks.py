"""ISP exits: transactions (add, set, remove, default, undo, UDP) with restore, ports and verification."""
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
import proxies

MAIN = {'host': '198.51.100.10', 'port': 1080, 'username': 'main', 'password': 'main-pass'}
DE = {'host': '192.0.2.50', 'port': 1080, 'username': 'de', 'password': 'de-pass'}
US = {'host': '192.0.2.60', 'port': 1080, 'username': 'us', 'password': 'us-pass'}
FOUND = {'198.51.100.10': {'exit_ip': '203.0.113.7', 'country': 'RU', 'udp_relays': ['198.51.100.10']},
         '192.0.2.50': {'exit_ip': '192.0.2.99', 'country': 'DE', 'udp_relays': None},
         '192.0.2.60': {'exit_ip': '192.0.2.98', 'country': 'US', 'udp_relays': ['192.0.2.60', '192.0.2.61']}}


MARZBAN_DEFAULT = {'remark': '🚀 Marz ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]', 'address': '{SERVER_IP}',
                   'port': None, 'sni': None, 'is_disabled': False}


def args(action, name=None, file=None, label=None, port=None, new_name=None):
    return SimpleNamespace(command='proxy', action=action, name=name, file=file, label=label, port=port,
                           new_name=new_name)


class Exits(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.paths = patch.multiple(vpn, STATE=root / 'state', CONF=root / 'conf', DATA=root / 'data',
                                    BASE=root / 'base', RUNTIME=root / 'conf/runtime.json',
                                    MANIFEST=root / 'state/transaction.json', ACCESS=root / 'state/access.json')
        self.paths.start()
        vpn.dump(vpn.MANIFEST, {'status': 'committed'})
        runtime = {'domain': 'vpn.example.com', 'server_ip': '203.0.113.10', 'uid': 999, 'ssh_ports': [22, 2222],
                   'dhcp_servers': [], 'default': 'main', 'client_udp': {'enabled': True, 'quic': False},
                   'exits': {'main': {'proxy': MAIN, 'expected_exit': '203.0.113.7', 'label': 'Main',
                                      'udp_relays': ['198.51.100.10']}}}
        vpn.assign_ports(runtime, 'main')
        vpn.save_runtime(runtime)
        vpn.dump(vpn.CONF / 'sing-box.json', vpn.gateway_config(runtime), mode=0o640)
        vpn.dump(vpn.DATA / 'xray_config.json', vpn.apply_exits(vpn.xray_config('vpn.example.com', 'K', ['00']), runtime))
        vpn.write(vpn.BASE / 'compose.json', vpn.compose_config(vpn.MARZBAN_IMAGE, {}, '/usr/local/lib/isp-vpn/xray-x'))
        self.hosts = {}
        self.events = []
        self.proxy_file = MAIN
        self.patches = [
            patch.object(management, 'login', return_value=({'vpn_user': 'u'}, 't')),
            patch.object(management, 'wait_login', return_value=({'vpn_user': 'u'}, 't')),
            patch.object(proxies, 'gateway_group', return_value=os.getgid()),
            patch.object(proxies, 'probe_proxy', side_effect=lambda v, c, proxy: dict(FOUND[proxy['host']])),
            patch.object(vpn, 'parse_proxy', side_effect=lambda path: dict(self.proxy_file)),
            patch.object(vpn, 'api', side_effect=self.api),
            patch.object(vpn, 'call', return_value=subprocess.CompletedProcess([], 0, b'', b'')),
            patch.object(vpn, 'test_xray'),
            patch.object(vpn, 'listening_ports', return_value=set()),
            patch.object(vpn, 'firewall_apply', side_effect=self.firewall),
            patch.object(vpn, 'systemd', side_effect=lambda *a, **k: self.events.append(a[-1])),
        ]
        for item in self.patches:
            item.start()
        self.verify = patch.object(vpn, 'verify', return_value={})
        self.verified = self.verify.start()

    def tearDown(self):
        self.verify.stop()
        for item in reversed(self.patches):
            item.stop()
        self.paths.stop()
        self.temp.cleanup()

    # Marzban stand-in: inbounds come from the Xray config file, hosts are stored per tag.
    def tags(self):
        return [x['tag'] for x in vpn.load(vpn.DATA / 'xray_config.json')['inbounds'] if x['protocol'] == 'vless']

    def api(self, method, path, value=None, token=None, form=False):
        if path == '/api/hosts':
            if method == 'PUT':
                unknown = set(value) - set(self.tags())
                assert not unknown, 'Marzban rejects unknown inbounds: %s' % unknown
                self.hosts.update(value)
            return {tag: self.hosts.get(tag, [dict(MARZBAN_DEFAULT)]) for tag in self.tags()}
        if path.startswith('/api/user/'):
            return {'username': 'u', 'inbounds': {'vless': self.tags()}, 'proxies': {'vless': {'id': 'x'}}}
        raise AssertionError(path)

    def firewall(self, check_only=False, config=None):
        if check_only:
            vpn.firewall_config(config)
        else:
            self.events.append('firewall')

    def runtime(self):
        return vpn.load_runtime()

    def add(self, name, proxy, **kwargs):
        self.proxy_file = proxy
        proxies.dispatch(vpn, args('add', name, 'proxy.txt', **kwargs))

    def snapshot(self):
        return {path: path.read_bytes() for path in (vpn.RUNTIME, vpn.CONF / 'sing-box.json', vpn.DATA / 'xray_config.json')}

    def test_add_exit_renders_every_component(self):
        self.add('de', DE)
        runtime = self.runtime()
        de = runtime['exits']['de']
        self.assertEqual((runtime['exits']['main']['port'], de['port']), (2053, 2083))
        self.assertEqual(de['label'], vpn.flag('DE') + ' DE')
        self.assertNotIn('udp_relays', de)
        gateway = vpn.load(vpn.CONF / 'sing-box.json')
        self.assertIn({'type': 'mixed', 'tag': 'exit-de', 'listen': '127.0.0.1', 'listen_port': de['socks']},
                      gateway['inbounds'])
        self.assertIn({'inbound': ['exit-de'], 'action': 'route', 'outbound': 'isp-de'}, gateway['route']['rules'])
        self.assertIn({'network': 'udp', 'action': 'reject', 'inbound': ['exit-de']}, gateway['route']['rules'])
        self.assertIn({'inbound': ['exit-de'], 'action': 'route', 'server': 'doh-de'}, gateway['dns']['rules'])
        self.assertEqual(gateway['route']['final'], 'isp-main')
        xray = vpn.load(vpn.DATA / 'xray_config.json')
        inbound = next(x for x in xray['inbounds'] if x['tag'] == 'exit-de')
        self.assertEqual(inbound['port'], 2083)
        self.assertEqual(inbound['streamSettings'], vpn.base_inbound(xray)['streamSettings'])
        self.assertEqual(xray['outbounds'][0]['protocol'], 'blackhole')
        rules = [r for r in xray['routing']['rules'] if r.get('inboundTag') == ['exit-de']]
        self.assertEqual(rules[-1], {'type': 'field', 'inboundTag': ['exit-de'], 'network': 'tcp,udp',
                                     'outboundTag': 'ISP-de'})
        self.assertEqual(self.hosts['exit-de'][0]['remark'], vpn.flag('DE') + ' DE')
        self.assertEqual(self.hosts['exit-de'][0]['port'], 2083)
        self.assertEqual(self.events, ['firewall', 'isp-vpn-egress', 'isp-vpn-marzban'])
        self.assertEqual(self.verified.call_args.kwargs['required'], {'de'})
        self.assertEqual(vpn.load(vpn.STATE / 'proxy-change.json')['status'], 'committed')
        # Older releases read the default exit from the legacy keys.
        self.assertEqual(vpn.load(vpn.RUNTIME)['proxy'], MAIN)

    def test_undo_restores_the_previous_state(self):
        before = self.runtime()
        # First reconciliation records the legacy panel's visibility for future default switches.
        before['exits']['main']['pinned_disabled'] = False
        self.add('de', DE)
        current = vpn.load_runtime()
        current['ssh_ports'].append(2223)
        vpn.save_runtime(current)
        before['ssh_ports'].append(2223)
        proxies.dispatch(vpn, args('undo'))
        self.assertEqual(self.runtime(), before)
        self.assertNotIn('exit-de', self.tags())
        self.assertEqual(vpn.load(vpn.STATE / 'proxy-change.json')['status'], 'undone')
        with self.assertRaises(vpn.Failure):
            proxies.dispatch(vpn, args('undo'))

    def test_failed_verification_restores_everything(self):
        before = self.snapshot()
        self.hosts = {'vless': [{'remark': 'before'}], 'exit-main': [{'remark': 'before'}]}
        self.verified.side_effect = [vpn.Failure('VLESS end-to-end test failed'), {}]
        with self.assertRaises(vpn.Failure):
            self.add('de', DE)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.hosts['vless'], [{'remark': 'before'}])
        self.assertEqual(self.events[-3:], ['firewall', 'isp-vpn-egress', 'isp-vpn-marzban'])
        self.assertEqual(vpn.load(vpn.STATE / 'proxy-change.json')['status'], 'failed-restored')

    def test_unverified_recovery_can_be_retried(self):
        self.verified.side_effect = [vpn.Failure('candidate failed'), vpn.Failure('gateway still down'), {}]
        with self.assertRaisesRegex(vpn.Failure, 'gateway still down'):
            self.add('de', DE)
        journal = vpn.STATE / 'proxy-change.json'
        self.assertEqual(vpn.load(journal)['status'], 'pending')
        proxies.proxy_undo(vpn)
        self.assertEqual(vpn.load(journal)['status'], 'undone')

    def test_removed_port_is_never_given_to_another_exit(self):
        self.add('de', DE)
        proxies.dispatch(vpn, args('remove', 'de'))
        runtime = self.runtime()
        self.assertEqual(runtime['retired_ports'], {'2083': 'de'})
        self.assertNotIn('exit-de', self.tags())
        self.add('us', US)
        self.assertEqual(self.runtime()['exits']['us']['port'], 2087)
        with self.assertRaises(vpn.Failure) as raised:
            self.add('fr', DE, port=2083)
        self.assertIn('removed exit "de"', str(raised.exception))
        self.add('de', DE)
        runtime = self.runtime()
        self.assertEqual(runtime['exits']['de']['port'], 2083)
        self.assertEqual(runtime['retired_ports'], {})
        sockets = [x['socks'] for x in runtime['exits'].values()]
        self.assertEqual(len(set(sockets)), 3)
        self.assertGreater(runtime['exits']['de']['socks'], runtime['exits']['us']['socks'])

    def test_reserved_and_ssh_ports_are_refused(self):
        for port in (443, 2222, 8443, 11005, 80):
            with self.assertRaises(vpn.Failure):
                self.add('de', DE, port=port)
        self.assertNotIn('de', self.runtime()['exits'])

    def test_default_switch(self):
        self.add('de', DE)
        self.events.clear()
        proxies.dispatch(vpn, args('default', 'de'))
        runtime = self.runtime()
        self.assertEqual(runtime['default'], 'de')
        self.assertEqual(vpn.load(vpn.CONF / 'sing-box.json')['route']['final'], 'isp-de')
        self.assertEqual(vpn.load(vpn.CONF / 'sing-box.json')['dns']['final'], 'doh-de')
        # The default exit has no UDP: port 443 blocks client UDP now, the "main" exit still relays it.
        xray = vpn.load(vpn.DATA / 'xray_config.json')
        self.assertIn({'type': 'field', 'network': 'udp', 'outboundTag': 'BLOCK'}, xray['routing']['rules'])
        self.assertIn('isp-vpn-marzban', self.events)
        self.assertEqual(self.verified.call_args.kwargs['required'], {'de'})
        self.assertEqual(vpn.load(vpn.RUNTIME)['proxy'], DE)
        self.assertEqual(vpn.load(vpn.RUNTIME)['udp'], {'enabled': False})
        with self.assertRaises(vpn.Failure):
            proxies.dispatch(vpn, args('remove', 'de'))
        proxies.dispatch(vpn, args('remove', 'main'))
        self.assertEqual(sorted(self.runtime()['exits']), ['de'])

    def test_default_profile_roundtrip(self):
        self.add('de', DE)
        for selected, visible, hidden in [('de', 'main', 'de'), ('main', 'de', 'main')]:
            proxies.dispatch(vpn, args('default', selected))
            self.assertFalse(self.hosts['exit-' + visible][0]['is_disabled'])
            self.assertTrue(self.hosts['exit-' + hidden][0]['is_disabled'])
            self.assertEqual(self.hosts['vless'][0]['remark'], 'Main · ' + vpn.exit_label(self.runtime(), selected))
        self.hosts['exit-de'][0]['is_disabled'] = True
        proxies.dispatch(vpn, args('default', 'de'))
        proxies.dispatch(vpn, args('undo'))
        self.assertTrue(self.hosts['exit-de'][0]['is_disabled'])
        self.assertTrue(self.hosts['exit-main'][0]['is_disabled'])

    def test_label_change_restarts_nothing(self):
        proxies.dispatch(vpn, args('set', 'main', label='RU home'))
        self.assertEqual(self.events, ['firewall'])
        self.assertEqual(self.hosts['exit-main'][0]['remark'], 'RU home')
        self.assertEqual(self.hosts['vless'][0]['remark'], 'Main · RU home')
        with self.assertRaises(vpn.Failure):
            proxies.dispatch(vpn, args('set', 'main', label='{USERNAME}'))

    def test_panel_edits_survive_every_command(self):
        proxies.dispatch(vpn, args('set', 'main', label='Main'))
        # Edited in the panel: the 443 name, an exit name, a switched-off profile, a fingerprint,
        # and a broken port that must be repaired.
        self.hosts['vless'][0].update(remark='Могсим VPN', fingerprint='firefox')
        self.hosts['exit-main'][0].update(remark='US ISP', is_disabled=True, port=9999)
        self.add('de', DE)
        self.assertEqual(self.hosts['vless'][0]['remark'], 'Main · US ISP')
        self.assertEqual(self.hosts['vless'][0]['fingerprint'], 'firefox')
        main = self.hosts['exit-main'][0]
        self.assertEqual((main['remark'], main['is_disabled'], main['port'], main['sni']),
                         ('US ISP', True, 2053, vpn.REALITY_SNI))
        self.assertEqual(self.runtime()['exits']['main']['label'], 'US ISP')
        self.assertEqual(self.hosts['exit-de'][0]['remark'], vpn.flag('DE') + ' DE')
        # An explicit --label wins over the panel name.
        proxies.dispatch(vpn, args('set', 'main', label='USA'))
        self.assertEqual((self.hosts['exit-main'][0]['remark'], self.runtime()['exits']['main']['label']),
                         ('USA', 'USA'))
        self.assertTrue(self.hosts['exit-main'][0]['is_disabled'])

    def test_rename_keeps_port_proxy_and_panel_settings(self):
        self.add('de', DE)
        before = self.runtime()['exits']['de']
        self.hosts['exit-de'][0].update(remark='Japan', is_disabled=True)
        self.events.clear()
        proxies.dispatch(vpn, args('rename', 'de', new_name='jp'))
        runtime = self.runtime()
        self.assertEqual(sorted(runtime['exits']), ['jp', 'main'])
        jp = runtime['exits']['jp']
        self.assertEqual((jp['proxy'], jp['port'], jp['socks'], jp['label']),
                         (before['proxy'], before['port'], before['socks'], 'Japan'))
        self.assertIn('exit-jp', self.tags())
        self.assertNotIn('exit-de', self.tags())
        gateway = vpn.load(vpn.CONF / 'sing-box.json')
        self.assertIn({'inbound': ['exit-jp'], 'action': 'route', 'outbound': 'isp-jp'}, gateway['route']['rules'])
        host = self.hosts['exit-jp'][0]
        self.assertEqual((host['remark'], host['is_disabled'], host['port']), ('Japan', True, 2083))
        self.assertEqual(self.events, ['firewall', 'isp-vpn-egress', 'isp-vpn-marzban'])
        with self.assertRaises(vpn.Failure):
            proxies.dispatch(vpn, args('rename', 'jp', new_name='main'))
        # The default exit can be renamed, too.
        proxies.dispatch(vpn, args('rename', 'main', new_name='us'))
        self.assertEqual(self.runtime()['default'], 'us')
        self.assertEqual(vpn.load(vpn.CONF / 'sing-box.json')['route']['final'], 'isp-us')
        proxies.dispatch(vpn, args('undo'))
        self.assertEqual(self.runtime()['default'], 'main')

    def test_readded_exit_starts_with_a_clean_profile(self):
        self.add('de', DE)
        self.hosts['exit-de'][0].update(remark='Old', is_disabled=True)
        proxies.dispatch(vpn, args('remove', 'de'))
        self.add('de', DE)   # Marzban still remembers the old host of exit-de
        host = self.hosts['exit-de'][0]
        self.assertEqual((host['remark'], host['is_disabled']), (vpn.flag('DE') + ' DE', False))

    def test_new_credentials_restart_only_the_gateway(self):
        self.proxy_file = US
        proxies.dispatch(vpn, args('set', file='new.txt'))
        main = self.runtime()['exits']['main']
        self.assertEqual((main['proxy'], main['expected_exit'], main['udp_relays']),
                         (US, '192.0.2.98', ['192.0.2.60', '192.0.2.61']))
        self.assertEqual(self.events, ['firewall', 'isp-vpn-egress'])
        self.assertEqual(self.verified.call_args.kwargs['required'], {'main'})

    def test_duplicates_and_pending_changes_are_refused(self):
        with self.assertRaises(vpn.Failure):
            self.add('copy', MAIN)
        with self.assertRaises(vpn.Failure):
            self.add('main', DE)
        with self.assertRaises(vpn.Failure):
            self.add('Bad-Name', DE)
        vpn.dump(vpn.STATE / 'proxy-change.json', {'status': 'pending', 'old_runtime': vpn.load(vpn.RUNTIME)})
        with self.assertRaises(vpn.Failure):
            self.add('de', DE)
        self.assertEqual(self.events, [])
        proxies.dispatch(vpn, args('undo'))
        self.assertEqual(sorted(self.runtime()['exits']), ['main'])

    def test_udp_enable_per_exit(self):
        self.add('de', DE)
        proxies.udp_set(vpn, False)
        self.assertFalse(self.runtime()['client_udp']['enabled'])
        self.assertNotIn('l4proto udp accept', vpn.firewall_config(self.runtime()))

        def probe(v, proxy, uid, expected=None):
            if proxy['host'] == DE['host']:
                raise vpn.Failure('UDP is NOT supported by the ISP proxy')
            return {'relay': '198.51.100.11', 'udp_exit': expected}
        with patch.object(management, 'udp_probe', side_effect=probe):
            proxies.udp_set(vpn, True)
        runtime = self.runtime()
        self.assertEqual(runtime['client_udp'], {'enabled': True, 'quic': False})
        self.assertEqual(runtime['exits']['main']['udp_relays'], ['198.51.100.10', '198.51.100.11'])
        self.assertNotIn('udp_relays', runtime['exits']['de'])
        self.assertEqual(self.verified.call_args.kwargs['required'], {'main'})
        self.assertIn('ip daddr { 198.51.100.10, 198.51.100.11 } meta l4proto udp accept',
                      vpn.firewall_config(runtime))
        with patch.object(management, 'udp_probe', side_effect=vpn.Failure('UDP is NOT supported')):
            with self.assertRaises(vpn.Failure):
                proxies.udp_set(vpn, True)


class Verify(unittest.TestCase):
    """The end-to-end check: a wrong IP always fails, an unreachable exit only when required."""

    def setUp(self):
        self.runtime = {'domain': 'vpn.example.com', 'uid': 999, 'ssh_ports': [22], 'default': 'main',
                        'exits': {'main': {'proxy': MAIN, 'expected_exit': '203.0.113.7'},
                                  'de': {'proxy': DE, 'expected_exit': '192.0.2.99'}}}
        for name in ('main', 'de'):
            vpn.assign_ports(self.runtime, name)
        self.answers = {'socks5h://127.0.0.1:10808': '203.0.113.7', None: '203.0.113.7',
                        'socks5h://127.0.0.1:%s' % self.runtime['exits']['main']['socks']: '203.0.113.7',
                        'socks5h://127.0.0.1:%s' % self.runtime['exits']['de']['socks']: '192.0.2.99'}
        self.patches = [patch.object(vpn, 'curl_ip', side_effect=self.curl),
                        patch.object(vpn, 'https_check'),
                        patch.object(vpn, 'ACCESS', Path('/nonexistent/access.json'))]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def curl(self, proxy=None):
        answer = self.answers[proxy]
        if answer is None:
            raise vpn.Failure('Command failed: curl (exit 7)')
        return answer

    def de_url(self):
        return 'socks5h://127.0.0.1:%s' % self.runtime['exits']['de']['socks']

    def test_all_exits_pass(self):
        result = vpn.verify(self.runtime)
        self.assertEqual(result['exits'], {'main': 'passed', 'de': 'passed'})

    def test_wrong_ip_fails_even_when_not_required(self):
        self.answers[self.de_url()] = '203.0.113.7'
        with self.assertRaises(vpn.Failure) as raised:
            vpn.verify(self.runtime, required=set())
        self.assertIn('"de" shows IP 203.0.113.7', str(raised.exception))

    def test_wrong_ip_before_optional_route_timeout(self):
        self.answers[None] = '192.0.2.222'
        pinned = 'socks5h://127.0.0.1:%s' % self.runtime['exits']['main']['socks']
        self.answers[pinned] = None
        with self.assertRaisesRegex(vpn.Failure, 'shows IP'):
            vpn.verify(self.runtime, required={'de'})

    def test_optional_exit_can_be_unreachable(self):
        self.answers[self.de_url()] = None
        self.assertEqual(vpn.verify(self.runtime, required=set())['exits']['de'], 'unreachable')
        with self.assertRaises(vpn.Failure):
            vpn.verify(self.runtime, required={'de'})
        with self.assertRaises(vpn.Failure):
            vpn.verify(self.runtime)


class Migration(unittest.TestCase):
    def test_legacy_runtime(self):
        legacy = {'domain': 'vpn.example.com', 'uid': 999, 'ssh_ports': [22], 'dhcp_servers': [],
                  'proxy': MAIN, 'expected_exit': '203.0.113.7',
                  'udp': {'enabled': True, 'quic': True, 'relays': ['198.51.100.10']}}
        runtime = vpn.normalize(legacy)
        self.assertEqual(runtime['default'], 'main')
        self.assertEqual(runtime['client_udp'], {'enabled': True, 'quic': True})
        self.assertEqual(runtime['exits']['main']['udp_relays'], ['198.51.100.10'])
        self.assertNotIn('proxy', runtime)
        with patch.object(vpn, 'listening_ports', return_value={2053}), \
                patch.object(vpn, 'lookup_country', return_value='RU'):
            management.migrate_exits(vpn, runtime)
        main = runtime['exits']['main']
        self.assertEqual((main['port'], main['socks'], main['label']), (2083, 11001, vpn.flag('RU') + ' RU'))
        saved = vpn.legacy_view(runtime)
        self.assertEqual((saved['proxy'], saved['expected_exit']), (MAIN, '203.0.113.7'))
        self.assertEqual(saved['udp'], {'enabled': True, 'quic': True, 'relays': ['198.51.100.10']})
        self.assertEqual(vpn.normalize(saved), runtime)
        rules = vpn.firewall_config(saved)
        self.assertIn('tcp dport { 22, 80, 443, 2083 } accept', rules)
        vpn.call(['nft', '-c', '-f', '-'], input=rules.encode())

    def test_exit_rules_are_replaced_not_duplicated(self):
        runtime = vpn.normalize({'domain': 'd.example', 'uid': 1, 'ssh_ports': [22], 'proxy': MAIN,
                                 'expected_exit': '203.0.113.7'})
        vpn.assign_ports(runtime, 'main')
        config = vpn.xray_config('d.example', 'K', ['00'])
        config['routing']['rules'].insert(1, {'type': 'field', 'domain': ['geosite:category-ads'],
                                              'outboundTag': 'BLOCK'})
        once = vpn.apply_exits(json.loads(json.dumps(config)), runtime)
        self.assertEqual(vpn.apply_exits(json.loads(json.dumps(once)), runtime), once)
        self.assertIn({'type': 'field', 'domain': ['geosite:category-ads'], 'outboundTag': 'BLOCK'},
                      once['routing']['rules'])
        runtime['exits'] = {'main': runtime['exits']['main']}
        del runtime['exits']['main']['port']
        self.assertEqual(vpn.apply_exits(once, runtime), config)


if __name__ == '__main__':
    unittest.main()
