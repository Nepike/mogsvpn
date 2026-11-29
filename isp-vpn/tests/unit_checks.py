from pathlib import Path
import sys
sys.path.insert(0, '/src')
import isp_vpn as vpn

# Stand-ins are only for offline unit validation in this disposable container.
vpn.install_control()
original = vpn.systemd
vpn.systemd = lambda *a, **kw: None
vpn.install_units()
dropin = '/etc/systemd/system/systemd-networkd.service.d/90-isp-vpn-guard.conf'
vpn.install_network_dependencies({'network_dropins': {dropin: None}})
vpn.systemd = original
vpn.write('/usr/bin/docker', '#!/bin/sh\nexit 0\n', 0o755)
vpn.write('/etc/systemd/system/docker.service', '[Unit]\nDescription=QA dependency\n[Service]\nExecStart=/bin/true\n', 0o644)
files = [str(p) for p in Path('/etc/systemd/system').glob('isp-vpn-*.service')]
files += [str(p) for p in Path('/etc/systemd/system').glob('isp-vpn-*.timer')]
if not Path('/usr/lib/systemd/system/systemd-networkd.service').exists():
    vpn.write('/etc/systemd/system/systemd-networkd.service',
              '[Unit]\nDescription=QA network service\nAfter=network-pre.target\n[Service]\nExecStart=/bin/true\n', 0o644)
files.append('systemd-networkd.service')
result = vpn.call(['systemd-analyze', 'verify', '--man=no', *files], check=False)
if result.returncode:
    print(result.stderr.decode(), file=sys.stderr)
    raise SystemExit(result.returncode)
guard = vpn.unit_configs()['isp-vpn-guard.service']
assert 'ExecStop=' not in '\n'.join(x for x in guard.splitlines() if not x.lstrip().startswith('#'))
assert 'Before=network-pre.target' in guard
assert 'Requires=isp-vpn-guard.service' in Path(dropin).read_text()
print('PASS: systemd services/timer syntax and dependency graph; stopping guard does not remove its rules')
