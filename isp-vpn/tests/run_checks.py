"""Run local Docker component checks. No host ports, host networking or VPS access."""
from pathlib import Path
import importlib.util
import json
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
suffix = uuid.uuid4().hex[:8]
network = 'isp-vpn-qa-' + suffix
peer = network + '-peer'
client = network + '-client'
marzban = network + '-marzban'
vpn_modules = ('isp_vpn.py', 'management.py', 'monitor.py', 'proxies.py')


def docker(*args, check=True, timeout=180):
    result = subprocess.run(['docker', *map(str, args)], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout.strip()


try:
    docker('network', 'create', '--internal', '--subnet', '198.18.77.0/24', network)
    docker('run', '-d', '--name', peer, '--network', network, '--cap-add', 'NET_ADMIN', 'isp-vpn-qa:local')
    docker('cp', ROOT / 'tests' / 'peer.py', peer + ':/src/tests/peer.py')
    docker('exec', '-d', peer, 'sh', '-c', 'exec python3 /src/tests/peer.py >/tmp/peer.log 2>&1')
    docker('run', '-d', '--name', client, '--network', network, '--cap-add', 'NET_ADMIN', 'isp-vpn-qa:local')
    for name in vpn_modules:
        docker('cp', ROOT / name, client + ':/src/' + name)
    docker('cp', ROOT / 'tests' / 'linux_checks.py', client + ':/src/tests/linux_checks.py')
    ip = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', peer)
    result = docker('exec', client, 'python3', '/src/tests/linux_checks.py', ip)
    print(result)
    for name in ('control_checks.py', 'unit_checks.py', 'management_checks.py', 'monitor_checks.py', 'udp_checks.py'):
        docker('cp', ROOT / 'tests' / name, client + ':/src/tests/' + name)
        print(docker('exec', client, 'python3', '/src/tests/' + name))
    spec = importlib.util.spec_from_file_location('isp_vpn_test', ROOT / 'isp_vpn.py')
    vpn = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vpn)
    fixture = ROOT / '.qa' / 'marzban-xray.json'
    fixture.parent.mkdir(exist_ok=True)
    fixture.write_text(json.dumps(vpn.xray_config('vpn.example.com', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', ['0123456789abcdef'])))
    # Real Marzban driving the pinned Xray core through its gRPC API, mounted as in production.
    docker('create', '--name', marzban, '--network', 'none',
           '--cap-drop', 'ALL', '--cap-add', 'NET_BIND_SERVICE', '--security-opt', 'no-new-privileges:true',
           '--mount', 'type=bind,src=%s,dst=%s,readonly' % (ROOT / '.qa' / 'xray', vpn.XRAY_MOUNT),
           '-e', 'XRAY_EXECUTABLE_PATH=%s/xray' % vpn.XRAY_MOUNT, '-e', 'XRAY_ASSETS_PATH=' + vpn.XRAY_MOUNT,
           '-e', 'XRAY_JSON=/tmp/isp-test.json', '-e', 'SQLALCHEMY_DATABASE_URL=sqlite:////tmp/isp-test.db',
           '-e', 'XRAY_SUBSCRIPTION_URL_PREFIX=https://vpn.example.com',
           vpn.MARZBAN_IMAGE)
    docker('cp', fixture, marzban + ':/tmp/isp-test.json')
    for name in vpn_modules:
        docker('cp', ROOT / name, marzban + ':/tmp/' + name)
    docker('cp', ROOT / 'tests' / 'marzban_check.py', marzban + ':/tmp/marzban_check.py')
    docker('start', marzban)
    print(docker('exec', marzban, 'python3', '/tmp/marzban_check.py'))
except Exception:
    print(docker('exec', peer, 'cat', '/tmp/peer.log', check=False))
    for name in (peer, client, marzban):
        print(docker('logs', name, check=False))
    print(docker('exec', client, 'sh', '-c',
                 'cat /tmp/gateway.log /tmp/front.log /tmp/client.log 2>/dev/null', check=False))
    print(docker('exec', client, 'nft', '-a', 'list', 'ruleset', check=False))
    print(docker('exec', client, 'ss', '-lntp', check=False))
    raise
finally:
    docker('rm', '-f', client, peer, marzban, check=False)
    docker('network', 'rm', network, check=False)
