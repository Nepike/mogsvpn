"""Alert state machine, delivery retries and the Telegram firewall exception."""
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.path.insert(0, '/src')
import isp_vpn as vpn
import monitor

DOMAIN = 'vpn.example.com'


class Evaluate(unittest.TestCase):
    def test_alert_needs_two_consecutive_failures(self):
        state = {}
        self.assertEqual(monitor.evaluate(state, {'egress': 'down'}, 0, 'boot', DOMAIN), [])
        messages = monitor.evaluate(state, {'egress': 'down'}, 120, 'boot', DOMAIN)
        self.assertEqual(len(messages), 1)
        self.assertIn('Выход через ISP: down', messages[0])
        self.assertEqual(monitor.evaluate(state, {'egress': 'down'}, 240, 'boot', DOMAIN), [])

    def test_single_glitch_is_silent(self):
        state = {}
        monitor.evaluate(state, {'egress': 'down'}, 0, 'boot', DOMAIN)
        self.assertEqual(monitor.evaluate(state, {'egress': None}, 120, 'boot', DOMAIN), [])
        self.assertEqual(state['checks'], {})

    def test_recovery_and_reminder(self):
        state = {}
        for now in (0, 120):
            monitor.evaluate(state, {'unit:isp-vpn-egress': 'не запущена'}, now, 'boot', DOMAIN)
        reminder = monitor.evaluate(state, {'unit:isp-vpn-egress': 'не запущена'}, 120 + monitor.REMIND_AFTER,
                                    'boot', DOMAIN)
        self.assertTrue(reminder and reminder[0].startswith('🟠'))
        recovered = monitor.evaluate(state, {'unit:isp-vpn-egress': None}, 30000, 'boot', DOMAIN)
        self.assertTrue(recovered[0].startswith('🟢') and 'isp-vpn-egress' in recovered[0])
        self.assertNotIn('reminded', state)

    def test_reboot_is_reported_once(self):
        state = {}
        self.assertEqual(monitor.evaluate(state, {}, 0, 'first', DOMAIN), [])
        self.assertIn('перезагрузился', monitor.evaluate(state, {}, 1, 'second', DOMAIN)[0])
        self.assertEqual(monitor.evaluate(state, {}, 2, 'second', DOMAIN), [])


class Delivery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.paths = patch.multiple(vpn, STATE=root / 'state', CONF=root / 'conf', RUNTIME=root / 'conf/runtime.json')
        self.paths.start()
        vpn.STATE.mkdir()
        vpn.dump(vpn.RUNTIME, {'domain': DOMAIN, 'notify_uid': 998})
        vpn.dump(vpn.CONF / 'telegram.json', {'token': '1:x', 'chat_id': 1, 'ips': []})

    def tearDown(self):
        self.paths.stop()
        self.temp.cleanup()

    def test_failed_delivery_is_retried_without_duplicates(self):
        sent = []
        attempts = iter([vpn.Failure('Telegram API is unreachable'), None, None])

        def fake_send(vpn_module, settings, message):
            outcome = next(attempts)
            if outcome:
                raise outcome
            sent.append(message)

        with patch.object(monitor, 'run_checks', return_value={'egress': 'down'}), \
                patch.object(monitor, 'send', side_effect=fake_send):
            for _ in range(4):
                monitor.monitor(vpn, SimpleNamespace(print=False))
        self.assertEqual(len(sent), 1)
        self.assertIn('Выход через ISP', sent[0])
        self.assertEqual(vpn.load(vpn.STATE / 'monitor.json')['outbox'], [])

    def test_unconfigured_monitor_does_nothing(self):
        (vpn.CONF / 'telegram.json').unlink()
        with patch.object(monitor, 'run_checks') as checks:
            monitor.monitor(vpn, SimpleNamespace(print=False))
        checks.assert_not_called()


class Exits(unittest.TestCase):
    def test_every_exit_is_checked_with_its_own_name(self):
        config = vpn.normalize({'domain': DOMAIN, 'uid': 999, 'ssh_ports': [22], 'default': 'main',
                                'client_udp': {'enabled': True, 'quic': False},
                                'exits': {'main': {'proxy': {}, 'expected_exit': '203.0.113.7',
                                                   'udp_relays': ['198.51.100.10']},
                                          'de': {'proxy': {}, 'expected_exit': '192.0.2.99'}}})
        for name in ('main', 'de'):
            vpn.assign_ports(config, name)
        self.assertEqual([name for name, _ in monitor.exit_checks(vpn, config)], ['egress', 'udp', 'egress:de'])
        self.assertEqual(vpn.exit_proxies(config, 'de'), ['socks5h://127.0.0.1:%s' % config['exits']['de']['socks']])
        self.assertEqual(vpn.exit_proxies(config, 'main')[:2], ['socks5h://127.0.0.1:10808', None])
        self.assertEqual(monitor.label('egress:de'), 'Выход через ISP, выход «de»')
        self.assertEqual(monitor.label('udp:de'), 'UDP через ISP, выход «de»')
        self.assertEqual(monitor.label('egress'), 'Выход через ISP')

    def test_wrong_exit_ip_is_reported(self):
        config = vpn.normalize({'domain': DOMAIN, 'uid': 999, 'ssh_ports': [22], 'default': 'main',
                                'exits': {'main': {'proxy': {}, 'expected_exit': '203.0.113.7'},
                                          'de': {'proxy': {}, 'expected_exit': '192.0.2.99', 'port': 2083,
                                                 'socks': 11002}}})
        answer = subprocess.CompletedProcess([], 0, b'203.0.113.7', b'')
        with patch.object(vpn, 'call', return_value=answer):
            self.assertIsNone(monitor.check_egress(vpn, config, 'main'))
            self.assertEqual(monitor.check_egress(vpn, config, 'de'), 'внешний IP 203.0.113.7 вместо 192.0.2.99')


class Network(unittest.TestCase):
    def test_only_telegram_addresses_are_used(self):
        settings = {'ips': ['1.2.3.4', '149.154.167.99']}
        self.assertEqual(monitor.addresses(settings, vpn.TELEGRAM_NETS), ['149.154.167.99', '149.154.167.220'])

    def test_firewall_with_alert_exception_is_valid(self):
        config = {'uid': 999, 'notify_uid': 998, 'proxy': {'host': '198.51.100.10', 'port': 1080},
                  'ssh_ports': [22, 2222], 'dhcp_servers': []}
        rules = vpn.firewall_config(config)
        self.assertEqual(rules.count('meta skuid 998'), 2)
        vpn.call(['nft', '-c', '-f', '-'], input=rules.encode())
        without = dict(config)
        without.pop('notify_uid')
        self.assertNotIn('skuid 998', vpn.firewall_config(without))


if __name__ == '__main__':
    unittest.main()
