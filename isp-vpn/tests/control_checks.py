import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, '/src')
import isp_vpn as vpn


class Recovery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.commands = []
        replacements = {name: self.root / name.lower() for name in ('STATE', 'DATA', 'BASE', 'CONF', 'LIB')}
        replacements.update(MANIFEST=replacements['STATE'] / 'transaction.json',
                            RUNTIME=replacements['CONF'] / 'runtime.json', ACCESS=replacements['STATE'] / 'access.json')
        self.paths = patch.multiple(vpn, **replacements)
        self.paths.start()
        self.fake_call = patch.object(vpn, 'call', self.record)
        self.fake_call.start()
        self.active = patch.object(vpn, 'is_active', lambda x: x in ('docker', 'systemd-networkd'))
        self.active.start()
        vpn.STATE.mkdir()
        vpn.DATA.mkdir()
        vpn.write(vpn.DATA / 'original.txt', 'before')

    def tearDown(self):
        self.active.stop()
        self.fake_call.stop()
        self.paths.stop()
        self.temp.cleanup()

    def record(self, args, **kwargs):
        self.commands.append([str(x) for x in args])
        return subprocess.CompletedProcess(args, 0, b'', b'')

    def transaction(self):
        legacy = [{'id':'original-container', 'restart':'always', 'running':True}]
        info = vpn.snapshot(legacy)
        dropin = self.root / 'network.conf'
        dropin.write_text('new')
        info['network_dropins'] = {str(dropin): 'original dependency'}
        vpn.save_manifest(info)
        vpn.backup_data(info)
        vpn.write(vpn.DATA / 'original.txt', 'after')
        return info, dropin

    def test_rollback_restores_data_and_dependencies(self):
        info, dropin = self.transaction()
        vpn.rollback()
        self.assertEqual((vpn.DATA / 'original.txt').read_text(), 'before')
        self.assertEqual(dropin.read_text(), 'original dependency')
        self.assertEqual(vpn.load(vpn.MANIFEST)['status'], 'rolled-back')
        self.assertIn(['docker', 'start', 'original-container'], self.commands)
        self.assertIn(['systemctl', 'start', 'systemd-networkd'], self.commands)
        self.assertFalse(any('flush' in command for command in self.commands))

    def test_automatic_rollback_does_not_touch_committed_install(self):
        info, _ = self.transaction()
        info['status'] = 'committed'
        vpn.save_manifest(info)
        self.commands.clear()
        vpn.rollback(automatic=True)
        self.assertEqual(self.commands, [])
        self.assertEqual((vpn.DATA / 'original.txt').read_text(), 'after')

    def test_recovery_keeps_guard_and_requires_explicit_direct_restore(self):
        info, dropin = self.transaction()
        info['guard_activated'] = True
        vpn.save_manifest(info)
        with patch.object(vpn, 'firewall_apply') as apply:
            vpn.rollback(automatic=True)
            apply.assert_called_once_with()
        self.assertEqual(vpn.load(vpn.MANIFEST)['status'], 'recovery')
        self.assertEqual((vpn.DATA / 'original.txt').read_text(), 'before')
        self.assertEqual(dropin.read_text(), 'new')
        self.assertIn(['systemctl', 'enable', 'isp-vpn-guard', 'isp-vpn-egress'], self.commands)
        self.assertFalse(any(c[:3] == ['nft', 'delete', 'table'] for c in self.commands))
        self.commands.clear()
        vpn.write(vpn.DATA / 'original.txt', 'recovered session')
        vpn.rollback(allow_direct=True)
        self.assertEqual(vpn.load(vpn.MANIFEST)['status'], 'rolled-back')
        self.assertEqual(dropin.read_text(), 'original dependency')
        self.assertEqual((vpn.DATA / 'original.txt').read_text(), 'recovered session')
        self.assertIn(['nft', 'delete', 'table', 'inet', 'isp_vpn_guard'], self.commands)

    def test_backup_on_resume_preserves_the_original_snapshot(self):
        info, _ = self.transaction()
        vpn.backup_data(info)
        backup = Path(info['backup']) / 'marzban-data' / 'original.txt'
        self.assertEqual(backup.read_text(), 'before')

    def test_commit_requires_a_different_ssh_connection(self):
        info, _ = self.transaction()
        info.update(status='pending', install_connection='old-connection')
        vpn.save_manifest(info)
        vpn.dump(vpn.RUNTIME, {})
        with patch.dict(os.environ, SSH_CONNECTION='old-connection'):
            with self.assertRaises(vpn.Failure): vpn.commit()
        with patch.dict(os.environ, SSH_CONNECTION='new-connection'), patch.object(vpn, 'verify', return_value={'ok':True}):
            vpn.commit()
        self.assertEqual(vpn.load(vpn.MANIFEST)['status'], 'committed')

    def test_timer_stops_only_the_matching_installer_pid(self):
        info, _ = self.transaction()
        child = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'])
        try:
            info.update(installer_pid=child.pid,
                        installer_start=Path('/proc/%s/stat' % child.pid).read_text().split()[21])
            vpn.save_manifest(info)
            vpn.rollback(automatic=True)
            self.assertEqual(child.wait(timeout=3), -signal.SIGKILL)
        finally:
            if child.poll() is None: child.kill()
            child.wait()


if __name__ == '__main__':
    unittest.main()
