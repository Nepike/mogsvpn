"""Component tests in a disposable network namespace; all proxy credentials are fake.

Two fake ISP proxies on the peer stand for two countries: A (port 1080, UDP relay, origin
ISP_TEST_ORIGIN, DNS answers .34) and B (port 1081, no UDP, origin ISP_TEST_ORIGIN_B, DNS .35).
"""
import contextlib
import http.server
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
import proxies

peer = sys.argv[1]
PROXY_A = {'host': peer, 'port': 1080, 'username': 'qa', 'password': 'qa-password'}
PROXY_B = {'host': peer, 'port': 1081, 'username': 'qa-b', 'password': 'qa-b-password'}
ORIGIN = 'http://93.184.216.34:18082'
A, B = 'ISP_TEST_ORIGIN', 'ISP_TEST_ORIGIN_B'
DNS_A, DNS_B = '93.184.216.34', '93.184.216.35'
NOTIFY_UID = 998
config = {'domain': 'cloudflare-dns.com', 'server_ip': '127.0.0.1', 'uid': 999, 'ssh_ports': [22],
          'dhcp_servers': [], 'notify_uid': NOTIFY_UID, 'default': 'main',
          'client_udp': {'enabled': False, 'quic': False},
          'exits': {'main': {'proxy': PROXY_A, 'expected_exit': '192.0.2.1', 'label': 'A', 'udp_relays': [peer]},
                    'b': {'proxy': PROXY_B, 'expected_exit': '192.0.2.2', 'label': 'B'}}}
for exit_name in ('main', 'b'):
    vpn.assign_ports(config, exit_name)
MAIN_PORT, B_PORT = config['exits']['main']['port'], config['exits']['b']['port']
MAIN_SOCKS, B_SOCKS = config['exits']['main']['socks'], config['exits']['b']['socks']
TELEGRAM_STANDIN = '198.18.77.220'   # served by peer.py
vpn.TELEGRAM_NETS = vpn.TELEGRAM_NETS + (TELEGRAM_STANDIN + '/32',)
SERVER_XRAY = ['/opt/isp-xray/xray']
SERVER_ENV = dict(os.environ, XRAY_LOCATION_ASSET='/opt/isp-xray')
USER = {'proxies': {'vless': {'id': 'a7c53578-98ba-4db5-a04f-4bb766059345', 'flow': 'xtls-rprx-vision'}}}
processes = []


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=20, **kwargs)
    if result.returncode:
        raise AssertionError(' '.join(args) + '\n' + result.stdout + result.stderr)
    return result.stdout.strip()


def get(url, extra=()):
    return run(['curl', '-q', '--noproxy', '*', '--fail', '--silent', '--show-error',
                '--connect-timeout', '2', '--max-time', '10', *extra, url])


def via(port):
    return ['--proxy', 'socks5h://127.0.0.1:%s' % port, '--noproxy', 'localhost']


def fails(url, extra=()):
    """The request must fail outright; above all it must not be answered by ANOTHER exit."""
    result = subprocess.run(['curl', '-q', '--noproxy', '*', '--silent', '--connect-timeout', '2',
                             '--max-time', '6', *extra, url], capture_output=True, text=True, timeout=10)
    assert result.returncode != 0 and 'ISP_TEST_ORIGIN' not in result.stdout, result.stdout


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


def start(args, log, **kwargs):
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=open(log, 'a'), **kwargs)
    processes.append(process)
    return process


def stop(process):
    process.terminate()
    process.wait(timeout=5)


def start_gateway():
    """Render runtime, firewall and sing-box from `config`, as a `proxy` change does."""
    vpn.save_runtime(config)
    gateway = vpn.gateway_config(config)
    # Benchmark-only destinations stay inside the internal Docker subnet (sing-box: private).
    subnet = ['198.18.77.0/24']
    gateway['route']['rules'][2:2] = [
        {'inbound': ['exit-' + name], 'ip_cidr': subnet, 'action': 'route', 'outbound': 'isp-' + name}
        for name in config['exits']] + [
        {'ip_cidr': subnet, 'action': 'route', 'outbound': 'isp-' + config['default']}]
    vpn.dump('/etc/isp-vpn/sing-box.json', gateway, mode=0o644)
    run(['/usr/local/bin/isp-sing-box', 'check', '-c', '/etc/isp-vpn/sing-box.json'])
    vpn.firewall_apply()
    process = subprocess.Popen(['/usr/local/bin/isp-sing-box', 'run', '-c', '/etc/isp-vpn/sing-box.json'],
                               user=999, group=999, stdout=open('/tmp/gateway.log', 'a'), stderr=subprocess.STDOUT)
    processes.append(process)
    time.sleep(1)
    assert process.poll() is None, Path('/tmp/gateway.log').read_text()
    return process


def start_xray(key, ids):
    server = vpn.apply_exits(vpn.xray_config(config['domain'], key, ids), config)
    for inbound in server['inbounds']:
        if inbound['protocol'] == 'vless':
            inbound['settings']['clients'] = [USER['proxies']['vless']]
    vpn.dump('/tmp/xray.json', server)
    run(SERVER_XRAY + ['run', '-test', '-config', '/tmp/xray.json'], env=SERVER_ENV)
    process = start(SERVER_XRAY + ['run', '-config', '/tmp/xray.json'], '/tmp/front.log', env=SERVER_ENV)
    time.sleep(1)
    return process


def start_client(key, ids, port):
    vpn.dump('/tmp/client.json', vpn.client_config(config['domain'], USER, key, ids[0], port))
    process = start(SERVER_XRAY + ['run', '-config', '/tmp/client.json'], '/tmp/client.log', env=SERVER_ENV)
    time.sleep(1)
    return process


def start_singbox_client(key, ids, port):
    # sing-box is the core of Throne and Hiddify: the subscription profiles must work there too.
    client = {'log': {'level': 'warn'},
              'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': 18081}],
              'outbounds': [{'type': 'vless', 'server': '127.0.0.1', 'server_port': port,
                             'uuid': USER['proxies']['vless']['id'], 'flow': 'xtls-rprx-vision',
                             'tls': {'enabled': True, 'server_name': vpn.REALITY_SNI,
                                     'utls': {'enabled': True, 'fingerprint': 'chrome'},
                                     'reality': {'enabled': True, 'public_key': vpn.public_key(key),
                                                 'short_id': ids[0]}}}]}
    vpn.dump('/tmp/singbox-client.json', client)
    process = start(['/usr/local/bin/isp-sing-box', 'run', '-c', '/tmp/singbox-client.json'], '/tmp/client.log')
    time.sleep(1)
    return process


def dns_query(name):
    labels = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.'))
    query_id = os.urandom(2)
    return query_id, query_id + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + labels + b'\x00\x00\x01\x00\x01'


def dns_over_vless(name='example.org'):
    """A query through the client's DNS port (VLESS -> server -> its exit); returns the A record."""
    query_id, packet = dns_query(name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
        conn.settimeout(10)
        conn.sendto(packet, ('127.0.0.1', 18053))
        reply = conn.recv(4096)
    assert reply[:2] == query_id and len(reply) >= 16, reply
    return socket.inet_ntoa(reply[-4:])


def dns_via_socks(port, name='example.org'):
    """A UDP DNS query through a local gateway inbound; returns the A record."""
    control = socket.create_connection(('127.0.0.1', port), timeout=5)
    datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        control.sendall(b'\x05\x01\x00')
        assert vpn.recv_exact(control, 2) == b'\x05\x00'
        relay_ip, relay_port = management.socks_udp_associate(vpn, control)
        relay = ('127.0.0.1' if relay_ip == '0.0.0.0' else relay_ip, relay_port)
        query_id, packet = dns_query(name)
        answer, _ = management.udp_exchange(datagram, relay, management.socks_udp_header('8.8.8.8', 53) + packet,
                                            lambda data: data[:2] == query_id)
        assert answer, 'no DNS answer through local port %s' % port
        return socket.inet_ntoa(answer[-4:])
    finally:
        datagram.close()
        control.close()


def udp_blocked(port, servers=management.STUN_SERVERS):
    try:
        management.local_udp_check(vpn, port=port, servers=servers)
    except vpn.Failure:
        return True
    return False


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
    with vpn.bootstrap_service(PROXY_A, 999, 999):
        options = ['--proxy', 'http://127.0.0.1:18080', '--noproxy', 'localhost']
        assert get('http://bootstrap.invalid:18082/', options) == A
        assert get('https://cloudflare-dns.com/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDb3JnAAABAAE',
                   [*options, '--output', '/dev/null', '--write-out', '%{http_code}']) == '200'
    print('PASS: bootstrap HTTP and HTTPS CONNECT adapter uses the authenticated ISP proxy', flush=True)

    # Legacy single-proxy runtime: older releases' keys are mirrored from the default exit.
    saved = vpn.legacy_view(vpn.normalize(config))
    assert saved['proxy'] == PROXY_A and saved['expected_exit'] == '192.0.2.1'
    assert vpn.normalize({'proxy': PROXY_A, 'expected_exit': '192.0.2.1', 'uid': 999,
                          'udp': {'enabled': True, 'quic': False, 'relays': [peer]}})['exits']['main']['udp_relays'] == [peer]

    gateway = start_gateway()
    assert get(ORIGIN) == A
    assert get(ORIGIN, via(10808)) == A
    assert get(ORIGIN, via(MAIN_SOCKS)) == A
    assert get(ORIGIN, via(B_SOCKS)) == B
    print('PASS: native TCP and 10808 use the default exit; each exit port reaches only its own ISP', flush=True)
    assert DNS_A in run(['dig', '@8.8.8.8', 'example.org', '+short', '+time=3', '+tries=1'])
    assert DNS_A in run(['dig', '@8.8.8.8', 'example.org', '+tcp', '+short', '+time=3', '+tries=1'])
    # The same name through both exits, A first: a shared cache would return A's answer to B.
    assert dns_via_socks(MAIN_SOCKS, 'cache.example') == DNS_A
    assert dns_via_socks(B_SOCKS, 'cache.example') == DNS_B
    assert dns_via_socks(B_SOCKS) == DNS_B and dns_via_socks(MAIN_SOCKS) == DNS_A
    print('PASS: UDP/TCP DNS becomes HTTPS through SOCKS; each exit resolves through its own ISP', flush=True)
    subprocess.run(['nft', 'delete', 'table', 'ip', 'isp_vpn_redirect'], check=True)
    denied(peer, 18082)
    denied(peer, 1080)
    denied(peer, 1081)
    denied(peer, 18082, uid=999)
    for proxy in (PROXY_A, PROXY_B):
        with vpn.socks_connect(proxy, '93.184.216.34', 18082, uid=999): pass
    vpn.firewall_apply()
    print('PASS: direct traffic blocked without NAT; only gateway UID + the configured ISP endpoints', flush=True)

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
    proxies.udp_command(vpn, SimpleNamespace(command='udp', action='test', name=None))
    try:
        proxies.udp_command(vpn, SimpleNamespace(command='udp', action='test', name='b'))
    except vpn.Failure as error:
        assert 'NOT supported' in str(error), error
    else:
        raise AssertionError('Proxy B has no UDP ASSOCIATE')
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
    print('PASS: udp test detects SOCKS5 UDP (DNS + STUN) per exit and leaves the firewall unchanged', flush=True)
    stop(gateway)
    fails(ORIGIN)
    print('PASS: gateway failure does not open direct egress', flush=True)
    gateway = start_gateway()

    key, ids = vpn.create_keys()
    vpn.write('/etc/isp-vpn/proxy-headers.conf', vpn.PROXY_HEADERS, 0o644)
    vpn.write('/etc/isp-vpn/nginx.conf', vpn.nginx_config(config['domain']), 0o644)
    run(['nginx', '-t', '-c', '/etc/isp-vpn/nginx.conf'])
    backend = http.server.ThreadingHTTPServer(('127.0.0.1', 8000), App)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    start(['nginx', '-c', '/etc/isp-vpn/nginx.conf', '-g', 'daemon off;'], '/tmp/front.log')
    xray_server = start_xray(key, ids)
    assert get('https://cloudflare-dns.com/dashboard/', ['--resolve', 'cloudflare-dns.com:443:127.0.0.1']) == 'MARZBAN_FRONTEND_FIXTURE'
    for port in (MAIN_PORT, B_PORT):
        assert get('https://cloudflare-dns.com:%d/dashboard/' % port,
                   ['--resolve', 'cloudflare-dns.com:%d:127.0.0.1' % port]) == 'MARZBAN_FRONTEND_FIXTURE'
    vpn.https_check(config['domain'], '/api/system', {401})
    vpn.https_check(config['domain'], '/docs', {404})
    print('PASS: real HTTPS through REALITY fallback + PROXY protocol on 443 and on every exit port', flush=True)
    ssh_listener = socket.socket()
    ssh_listener.bind(('0.0.0.0', 22))
    ssh_listener.listen()
    def ssh_banner():
        conn, _ = ssh_listener.accept()
        with conn: conn.sendall(b'SSH-2.0-local-fixture\r\n')
    threading.Thread(target=ssh_banner, daemon=True).start()
    run(['nft', 'insert', 'rule', 'ip', 'isp_vpn_redirect', 'prerouting', 'meta', 'nftrace', 'set', '1'])
    run(['nft', 'insert', 'rule', 'ip', 'isp_vpn_redirect', 'output', 'meta', 'nftrace', 'set', '1'])
    processes.append(subprocess.Popen(['nft', 'monitor', 'trace'], stdout=open('/tmp/trace.log', 'w')))
    observed = get('http://93.184.216.34:18082/probe?gateway=%s&exit=%d&exit=%d' % (my_ip, MAIN_PORT, B_PORT))
    assert observed == peer, observed
    print('PASS: incoming HTTPS (443 + exit ports)/SSH replies; real client IP; bridged TCP/DNS', flush=True)

    for port, origin, dns in ((443, A, DNS_A), (MAIN_PORT, A, DNS_A), (B_PORT, B, DNS_B)):
        client = start_client(key, ids, port)
        assert get(ORIGIN, via(18081)) == origin, port
        assert dns_over_vless() == dns, port
        stop(client)
    print('PASS: real VLESS + REALITY + Vision (Xray %s): 443 -> default exit; each exit port -> its ISP, '
          'DNS included' % vpn.XRAY_VERSION, flush=True)
    for port, origin in ((443, A), (B_PORT, B)):
        client = start_singbox_client(key, ids, port)
        assert get(ORIGIN, via(18081)) == origin, port
        stop(client)
    print('PASS: sing-box %s client (Throne/Hiddify core) through the subscription profiles' % vpn.SING_VERSION,
          flush=True)

    # Exit B's ISP goes down: B fails closed and never falls back to A; A keeps working.
    run(['nft', 'insert', 'rule', 'inet', 'isp_vpn_guard', 'output', 'meta', 'skuid', '999',
         'ip', 'daddr', peer, 'tcp', 'dport', '1081', 'drop'])
    try:
        fails(ORIGIN, via(B_SOCKS))
        assert get(ORIGIN, via(MAIN_SOCKS)) == A
        client = start_client(key, ids, B_PORT)
        fails(ORIGIN, via(18081))
        stop(client)
        client = start_client(key, ids, MAIN_PORT)
        assert get(ORIGIN, via(18081)) == A
        stop(client)
    finally:
        vpn.firewall_apply()
    print('PASS: an exit whose ISP is down fails closed: no fallback to another exit', flush=True)

    # Default switch: 443, server traffic and DNS move to B; pinned exits stay where they are.
    config['default'] = 'b'
    stop(gateway)
    gateway = start_gateway()
    assert get(ORIGIN) == B and get(ORIGIN, via(10808)) == B
    assert get(ORIGIN, via(MAIN_SOCKS)) == A and get(ORIGIN, via(B_SOCKS)) == B
    assert DNS_B in run(['dig', '@8.8.8.8', 'switch.example', '+short', '+time=3', '+tries=1'])
    for port, origin in ((443, B), (MAIN_PORT, A), (B_PORT, B)):
        client = start_client(key, ids, port)
        assert get(ORIGIN, via(18081)) == origin, port
        stop(client)
    config['default'] = 'main'
    stop(gateway)
    gateway = start_gateway()
    assert get(ORIGIN) == A
    print('PASS: default exit switch moves port 443 and server traffic; pinned exit ports unchanged', flush=True)

    # Client UDP on: exit A relays it, exit B (proxy without UDP) blocks it but keeps DNS.
    config['client_udp'] = {'enabled': True, 'quic': False}
    stop(gateway)
    gateway = start_gateway()
    rules = run(['nft', 'list', 'chain', 'inet', 'isp_vpn_guard', 'output'])
    assert 'meta skuid 999 ip daddr %s meta l4proto udp accept' % peer in rules, rules
    stop(xray_server)
    xray_server = start_xray(key, ids)
    assert management.local_udp_check(vpn), 'gateway UDP (port 443 route)'
    assert management.local_udp_check(vpn, port=MAIN_SOCKS), 'exit A UDP'
    assert udp_blocked(B_SOCKS), 'exit B must not relay UDP'
    assert dns_via_socks(B_SOCKS) == DNS_B
    client = start_client(key, ids, 443)
    assert management.local_udp_check(vpn, port=18081), 'client UDP through VLESS'
    assert dns_over_vless() == DNS_A
    assert udp_blocked(18081, (('93.184.216.34', 443),)), 'QUIC (UDP/443) must stay blocked by default'
    stop(client)
    client = start_client(key, ids, B_PORT)
    assert udp_blocked(18081), 'client UDP through exit B must be blocked'
    assert dns_over_vless() == DNS_B
    stop(client)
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
    print('PASS: client UDP per exit: A relays (QUIC blocked), B without UDP blocks it and keeps DNS; '
          'no other direct UDP', flush=True)
    client = start_singbox_client(key, ids, 443)
    assert management.local_udp_check(vpn, port=18081), 'sing-box client UDP through VLESS'
    stop(client)
    print('PASS: sing-box client UDP (XUDP) through the same profile', flush=True)
    print('ALL LINUX COMPONENT CHECKS PASSED', flush=True)
finally:
    if sys.exc_info()[0] and Path('/tmp/trace.log').exists():
        print(Path('/tmp/trace.log').read_text()[-13000:], flush=True)
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired): process.wait(timeout=3)
