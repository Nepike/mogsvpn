"""Component tests in a disposable network namespace; all proxy credentials are fake."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
sys.path.insert(0, '/src')
import isp_vpn as vpn
import management

peer = sys.argv[1]
proxy = {'host': peer, 'port': 1080, 'username': 'qa', 'password': 'qa-password'}
NOTIFY_UID = 998
config = {'domain': 'cloudflare-dns.com', 'uid': 999, 'proxy': proxy,
          'ssh_ports': [22], 'dhcp_servers': [], 'notify_uid': NOTIFY_UID}
TELEGRAM_STANDIN = '198.18.77.220'   # served by peer.py
vpn.TELEGRAM_NETS = vpn.TELEGRAM_NETS + (TELEGRAM_STANDIN + '/32',)
SERVER_XRAY = ['/opt/isp-xray/xray']
SERVER_ENV = dict(os.environ, XRAY_LOCATION_ASSET='/opt/isp-xray')
processes = []


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=20, **kwargs)
    if result.returncode:
        raise AssertionError(' '.join(args) + '\n' + result.stdout + result.stderr)
    return result.stdout.strip()


def get(url, extra=()):
    return run(['curl', '-q', '--noproxy', '*', '--fail', '--silent', '--show-error',
                '--connect-timeout', '2', '--max-time', '10', *extra, url])


def denied(ip, port, uid=0):
    previous = os.geteuid()
    os.seteuid(uid)
    sock = socket.socket()
    os.seteuid(previous)
    sock.settimeout(1)
    try:
        sock.connect((ip, port))
    except OSError:
        return
    finally:
        sock.close()
    raise AssertionError('Forbidden direct connection succeeded')


class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        code = 401 if self.path == '/api/system' else 404 if self.path == '/docs' else 200
        body = b'MARZBAN_FRONTEND_FIXTURE'
        if self.path == '/client-ip':
            body = self.headers.get('X-Real-IP', '').encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


try:
    with socket.create_connection((peer, 18082), timeout=3): pass
    my_ip = run(['hostname', '-I']).split()[0]
    run(['ip', 'link', 'set', 'eth0', 'name', 'docker-test0'])
    run(['ip', 'route', 'replace', 'default', 'via', peer])
    with vpn.bootstrap_service(proxy, 999, 999):
        options = ['--proxy', 'http://127.0.0.1:18080', '--noproxy', 'localhost']
        assert get('http://bootstrap.invalid:18082/', options) == 'ISP_TEST_ORIGIN'
        assert get('https://cloudflare-dns.com/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDb3JnAAABAAE',
                   [*options, '--output', '/dev/null', '--write-out', '%{http_code}']) == '200'
    print('PASS: bootstrap HTTP and HTTPS CONNECT adapter uses the authenticated ISP proxy', flush=True)
    vpn.dump('/etc/isp-vpn/runtime.json', config)
    gateway_config = vpn.sing_config(proxy)
    # Benchmark-only destination stays inside the internal Docker subnet.
    gateway_config['route']['rules'].insert(2, {'ip_cidr':['198.18.77.0/24'], 'action':'route', 'outbound':'isp'})
    vpn.dump('/etc/isp-vpn/sing-box.json', gateway_config, mode=0o644)
    run(['/usr/local/bin/isp-sing-box', 'check', '-c', '/etc/isp-vpn/sing-box.json'])
    vpn.firewall_apply()
    gateway = subprocess.Popen(['/usr/local/bin/isp-sing-box', 'run', '-c', '/etc/isp-vpn/sing-box.json'],
                               user=999, group=999, stdout=open('/tmp/gateway.log', 'w'),
                               stderr=subprocess.STDOUT)
    processes.append(gateway)
    time.sleep(1)
    assert gateway.poll() is None, Path('/tmp/gateway.log').read_text()
    assert get('http://93.184.216.34:18082') == 'ISP_TEST_ORIGIN'
    assert get('http://93.184.216.34:18082', ['--proxy', 'socks5h://127.0.0.1:10808', '--noproxy', 'localhost']) == 'ISP_TEST_ORIGIN'
    print('PASS: native TCP and local SOCKS use the authenticated ISP gateway', flush=True)
    assert '93.184.216.34' in run(['dig', '@8.8.8.8', 'example.org', '+short', '+time=3', '+tries=1'])
    assert '93.184.216.34' in run(['dig', '@8.8.8.8', 'example.org', '+tcp', '+short', '+time=3', '+tries=1'])
    print('PASS: UDP/TCP DNS becomes HTTPS through SOCKS', flush=True)
    call = subprocess.run(['nft', 'delete', 'table', 'ip', 'isp_vpn_redirect'], check=True)
    denied(peer, 18082)
    denied(peer, 1080)
    denied(peer, 18082, uid=999)
    with vpn.socks_connect(proxy, '93.184.216.34', 18082, uid=999): pass
    vpn.firewall_apply()
    print('PASS: direct traffic blocked without NAT; only gateway UID + exact ISP endpoint allowed', flush=True)

    def telegram_banner(uid):
        sock = vpn.open_socket(uid)
        sock.settimeout(3)
        try:
            sock.connect((TELEGRAM_STANDIN, 443))
            return sock.recv(16)
        except socket.timeout:
            return b''
        finally:
            sock.close()
    assert telegram_banner(NOTIFY_UID) == b'DIRECT\n'
    assert telegram_banner(0) != b'DIRECT\n'
    print('PASS: only the alert UID reaches the Telegram network directly; other UIDs still use the ISP', flush=True)
    management.udp_command(vpn, SimpleNamespace(command='udp', action='test'))
    assert 'isp-vpn-udp-test' not in run(['nft', 'list', 'chain', 'inet', 'isp_vpn_guard', 'output'])
    probe = vpn.open_socket(999, socket.SOCK_DGRAM)
    try:
        probe.sendto(b'x', (peer, 5353))
    except PermissionError:
        pass
    else:
        raise AssertionError('The gateway UID sent UDP without the temporary test rule')
    finally:
        probe.close()
    print('PASS: udp-test detects SOCKS5 UDP (DNS + STUN) and leaves the firewall unchanged', flush=True)
    gateway.terminate(); gateway.wait(timeout=5)
    result = subprocess.run(['curl', '-q', '--noproxy', '*', '--connect-timeout', '1', '--max-time', '2',
                             'http://93.184.216.34:18082'], capture_output=True)
    assert result.returncode != 0
    print('PASS: gateway failure does not open direct egress', flush=True)
    gateway = subprocess.Popen(['/usr/local/bin/isp-sing-box', 'run', '-c', '/etc/isp-vpn/sing-box.json'],
                               user=999, group=999, stdout=open('/tmp/gateway.log', 'a'),
                               stderr=subprocess.STDOUT)
    processes.append(gateway)
    time.sleep(1)
    key, ids = vpn.create_keys()
    user = {'proxies': {'vless': {'id': 'a7c53578-98ba-4db5-a04f-4bb766059345', 'flow': 'xtls-rprx-vision'}}}
    server = vpn.xray_config(config['domain'], key, ids)
    server['inbounds'][0]['settings']['clients'] = [user['proxies']['vless']]
    vpn.dump('/tmp/xray.json', server)
    run(SERVER_XRAY + ['run', '-test', '-config', '/tmp/xray.json'], env=SERVER_ENV)
    vpn.write('/etc/isp-vpn/proxy-headers.conf', vpn.PROXY_HEADERS, 0o644)
    vpn.write('/etc/isp-vpn/nginx.conf', vpn.nginx_config(config['domain']), 0o644)
    run(['nginx', '-t', '-c', '/etc/isp-vpn/nginx.conf'])
    backend = http.server.ThreadingHTTPServer(('127.0.0.1', 8000), App)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    for cmd in (['nginx', '-c', '/etc/isp-vpn/nginx.conf', '-g', 'daemon off;'],
                SERVER_XRAY + ['run', '-config', '/tmp/xray.json']):
        processes.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open('/tmp/front.log','a'),
                                          env=SERVER_ENV))
    xray_server = processes[-1]
    time.sleep(1)
    assert get('https://cloudflare-dns.com/dashboard/', ['--resolve', 'cloudflare-dns.com:443:127.0.0.1']) == 'MARZBAN_FRONTEND_FIXTURE'
    vpn.https_check(config['domain'], '/api/system', {401})
    vpn.https_check(config['domain'], '/docs', {404})
    print('PASS: real HTTPS through REALITY fallback + PROXY protocol on the same port 443', flush=True)
    ssh_listener = socket.socket()
    ssh_listener.bind(('0.0.0.0', 22))
    ssh_listener.listen()
    def ssh_banner():
        conn, _ = ssh_listener.accept()
        with conn: conn.sendall(b'SSH-2.0-local-fixture\r\n')
    threading.Thread(target=ssh_banner, daemon=True).start()
    run(['nft', 'insert', 'rule', 'ip', 'isp_vpn_redirect', 'prerouting', 'meta', 'nftrace', 'set', '1'])
    run(['nft', 'insert', 'rule', 'ip', 'isp_vpn_redirect', 'output', 'meta', 'nftrace', 'set', '1'])
    processes.append(subprocess.Popen(['nft','monitor','trace'], stdout=open('/tmp/trace.log','w')))
    observed = get('http://93.184.216.34:18082/probe?gateway=' + my_ip)
    assert observed == peer, observed
    print('PASS: incoming HTTPS/SSH replies; real client IP; bridged TCP/DNS through the gateway', flush=True)
    vpn.dump('/tmp/client.json', vpn.client_config(config['domain'], user, key, ids[0]))
    # Keep this connection entirely inside the namespace, without public DNS.
    client = json.loads(Path('/tmp/client.json').read_text())
    client['outbounds'][0]['settings']['vnext'][0]['address'] = '127.0.0.1'
    vpn.dump('/tmp/client.json', client)
    xray_client = subprocess.Popen(SERVER_XRAY + ['run', '-config', '/tmp/client.json'], env=SERVER_ENV,
                                   stdout=subprocess.DEVNULL, stderr=open('/tmp/client.log', 'w'))
    processes.append(xray_client)
    time.sleep(1)
    assert get('http://93.184.216.34:18082', ['--proxy', 'socks5h://127.0.0.1:18081', '--noproxy', 'localhost']) == 'ISP_TEST_ORIGIN'
    vpn.check_vless_dns()
    print('PASS: real VLESS + REALITY + Vision (Xray %s) -> local gateway -> authenticated SOCKS5'
          % vpn.XRAY_VERSION, flush=True)
    xray_client.terminate(); xray_client.wait(timeout=5)
    # sing-box is the core of Throne and Hiddify: the subscription profile must work there too.
    singbox_client = {'log': {'level': 'warn'},
                      'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': 18081}],
                      'outbounds': [{'type': 'vless', 'server': '127.0.0.1', 'server_port': 443,
                                     'uuid': user['proxies']['vless']['id'], 'flow': 'xtls-rprx-vision',
                                     'tls': {'enabled': True, 'server_name': vpn.REALITY_SNI,
                                             'utls': {'enabled': True, 'fingerprint': 'chrome'},
                                             'reality': {'enabled': True, 'public_key': vpn.public_key(key),
                                                         'short_id': ids[0]}}}]}
    vpn.dump('/tmp/singbox-client.json', singbox_client)
    processes.append(subprocess.Popen(['/usr/local/bin/isp-sing-box', 'run', '-c', '/tmp/singbox-client.json'],
                                      stdout=subprocess.DEVNULL, stderr=open('/tmp/client.log', 'a')))
    time.sleep(1)
    assert get('http://93.184.216.34:18082', ['--proxy', 'socks5h://127.0.0.1:18081', '--noproxy', 'localhost']) == 'ISP_TEST_ORIGIN'
    print('PASS: sing-box %s client (Throne/Hiddify core) through the same REALITY profile' % vpn.SING_VERSION,
          flush=True)
    processes[-1].terminate(); processes[-1].wait(timeout=5)

    # UDP on: firewall + gateway + Xray server, exactly as `isp-vpn udp enable` renders them.
    config['udp'] = {'enabled': True, 'quic': False, 'relays': [peer]}
    vpn.dump('/etc/isp-vpn/runtime.json', config)
    vpn.firewall_apply()
    gateway.terminate(); gateway.wait(timeout=5)
    udp_gateway = vpn.gateway_config(config)
    udp_gateway['route']['rules'].insert(2, {'ip_cidr': ['198.18.77.0/24'], 'action': 'route', 'outbound': 'isp'})
    vpn.dump('/etc/isp-vpn/sing-box.json', udp_gateway, mode=0o644)
    run(['/usr/local/bin/isp-sing-box', 'check', '-c', '/etc/isp-vpn/sing-box.json'])
    gateway = subprocess.Popen(['/usr/local/bin/isp-sing-box', 'run', '-c', '/etc/isp-vpn/sing-box.json'],
                               user=999, group=999, stdout=open('/tmp/gateway.log', 'a'), stderr=subprocess.STDOUT)
    processes.append(gateway)
    xray_server.terminate(); xray_server.wait(timeout=5)
    vpn.dump('/tmp/xray.json', vpn.apply_udp_routing(server, config['udp']))
    run(SERVER_XRAY + ['run', '-test', '-config', '/tmp/xray.json'], env=SERVER_ENV)
    processes.append(subprocess.Popen(SERVER_XRAY + ['run', '-config', '/tmp/xray.json'], env=SERVER_ENV,
                                      stdout=subprocess.DEVNULL, stderr=open('/tmp/front.log', 'a')))
    xray_client = subprocess.Popen(SERVER_XRAY + ['run', '-config', '/tmp/client.json'], env=SERVER_ENV,
                                   stdout=subprocess.DEVNULL, stderr=open('/tmp/client.log', 'a'))
    processes.append(xray_client)
    time.sleep(1.5)
    assert management.local_udp_check(vpn), 'gateway UDP'
    assert management.local_udp_check(vpn, port=18081), 'client UDP through VLESS'
    vpn.check_vless_dns()
    try:
        management.local_udp_check(vpn, port=18081, servers=(('93.184.216.34', 443),))
    except vpn.Failure:
        pass
    else:
        raise AssertionError('QUIC (UDP/443) must stay blocked by default')
    for uid, target in ((999, '198.18.77.100'), (0, peer)):
        probe = vpn.open_socket(uid, socket.SOCK_DGRAM)
        try:
            probe.sendto(b'x', (target, 5353))
        except PermissionError:
            pass
        else:
            raise AssertionError('Direct UDP must stay blocked except gateway UID -> ISP relay')
        finally:
            probe.close()
    print('PASS: client UDP over VLESS -> gateway -> ISP UDP relay; QUIC blocked; no other direct UDP', flush=True)
    xray_client.terminate(); xray_client.wait(timeout=5)
    processes.append(subprocess.Popen(['/usr/local/bin/isp-sing-box', 'run', '-c', '/tmp/singbox-client.json'],
                                      stdout=subprocess.DEVNULL, stderr=open('/tmp/client.log', 'a')))
    time.sleep(1)
    assert management.local_udp_check(vpn, port=18081), 'sing-box client UDP through VLESS'
    print('PASS: sing-box client UDP (XUDP) through the same profile', flush=True)
    print('ALL LINUX COMPONENT CHECKS PASSED', flush=True)
finally:
    if sys.exc_info()[0] and Path('/tmp/trace.log').exists():
        print(Path('/tmp/trace.log').read_text()[-13000:], flush=True)
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired): process.wait(timeout=3)
