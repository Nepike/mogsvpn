import base64
import http.server
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import urllib.parse
import sys
sys.path.insert(0, '/src')
import isp_vpn as vpn


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        body = b'ISP_TEST_ORIGIN\n'
        if self.path.startswith('/probe?'):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            ip = str(__import__('ipaddress').IPv4Address(query['gateway'][0]))
            result = subprocess.run(['curl', '-q', '--noproxy', '*', '--fail', '--silent',
                '--show-error', '--max-time', '5', '--resolve', 'cloudflare-dns.com:443:' + ip,
                'https://cloudflare-dns.com/client-ip'], capture_output=True)
            assert result.returncode == 0, result.stderr
            for port in query.get('exit', []):
                # Exit ports answer from outside like 443: firewall input and reply rules.
                port = int(port)
                other = subprocess.run(['curl', '-q', '--noproxy', '*', '--fail', '--silent', '--show-error',
                    '--max-time', '5', '--resolve', 'cloudflare-dns.com:%d:%s' % (port, ip),
                    'https://cloudflare-dns.com:%d/client-ip' % port], capture_output=True)
                assert other.returncode == 0 and other.stdout == result.stdout, other.stderr
            with socket.create_connection((ip, 22), timeout=3) as ssh:
                assert ssh.recv(80).startswith(b'SSH-2.0-')
            for target in ('198.18.77.100', '198.18.77.101'):
                subprocess.run(['ip', 'route', 'replace', target + '/32', 'via', ip], check=True)
            http = subprocess.run(['curl', '-q', '--noproxy', '*', '--fail', '--silent',
                         '--max-time', '5', 'http://198.18.77.100:18082/'], capture_output=True)
            assert http.returncode == 0 and b'ISP_TEST_ORIGIN' in http.stdout, http.stderr
            dns = subprocess.run(['dig', '@198.18.77.101', 'bridged.example', '+short', '+time=3', '+tries=1'], capture_output=True)
            assert dns.returncode == 0 and b'93.184.216.34' in dns.stdout, dns.stdout
            body = result.stdout
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def dns_answer(query, ip='93.184.216.34'):
    end = 12
    while query[end]: end += query[end] + 1
    end += 5
    question = query[12:end]
    is_a = question[-4:-2] == b'\x00\x01'
    response = query[:2] + b'\x81\x80\x00\x01' + struct.pack('!H', int(is_a)) + b'\0\0\0\0' + question
    if is_a:
        response += b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04' + socket.inet_aton(ip)
    return response


def stun_answer(request, client):
    """Binding success with XOR-MAPPED-ADDRESS = the address the relay saw."""
    port = struct.pack('!H', client[1] ^ 0x2112)
    address = bytes(a ^ b for a, b in zip(socket.inet_aton(client[0]), request[4:8]))
    attribute = struct.pack('!HH', 0x0020, 8) + b'\x00\x01' + port + address
    return struct.pack('!HH', 0x0101, len(attribute)) + request[4:20] + attribute


def udp_relay(control, relay):
    """Minimal SOCKS5 UDP relay: answers DNS and STUN itself, lives as long as the TCP session."""
    while True:
        ready, _, _ = select.select([control, relay], [], [], 30)
        if not ready or (control in ready and not control.recv(1)):
            return
        if relay in ready:
            data, client = relay.recvfrom(65535)
            size = {1: 4, 4: 16}.get(data[3], 1 + data[4] if data[3] == 3 else 0)
            header, payload = data[:4 + size + 2], data[4 + size + 2:]
            if struct.unpack('!H', header[-2:])[0] == 53:
                reply = dns_answer(payload)
            elif payload[4:8] == b'\x21\x12\xa4\x42':
                reply = stun_answer(payload, client)
            else:
                continue
            relay.sendto(header + reply, client)


class DNS(http.server.BaseHTTPRequestHandler):
    answer_ip = '93.184.216.34'
    def log_message(self, *args): pass
    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers['Content-Length'])))
    def do_GET(self):
        value = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)['dns'][0]
        self.answer(base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)))
    def answer(self, query):
        response = dns_answer(query, self.answer_ip)
        self.send_response(200)
        self.send_header('Content-Type', 'application/dns-message')
        self.send_header('Content-Length', str(len(response)))
        self.end_headers()
        self.wfile.write(response)


class SOCKS(socketserver.BaseRequestHandler):
    """ISP proxy A (port 1080): UDP relay, origin 18082, DoH answers 93.184.216.34."""
    credentials = (b'qa', b'qa-password')
    origin, doh, udp = 18082, '127.0.0.1', True

    def handle(self):
        s = self.request
        s.settimeout(10)
        try:
            h = vpn.recv_exact(s, 2)
            vpn.recv_exact(s, h[1])
            s.sendall(b'\x05\x02')
            h = vpn.recv_exact(s, 2)
            username = vpn.recv_exact(s, h[1])
            password = vpn.recv_exact(s, vpn.recv_exact(s, 1)[0])
            if (username, password) != self.credentials:
                s.sendall(b'\x01\x01'); return
            s.sendall(b'\x01\x00')
            h = vpn.recv_exact(s, 4)
            if h[3] == 1: host = socket.inet_ntoa(vpn.recv_exact(s, 4))
            elif h[3] == 3: host = vpn.recv_exact(s, vpn.recv_exact(s, 1)[0]).decode()
            else: return
            port = struct.unpack('!H', vpn.recv_exact(s, 2))[0]
            if h[1] == 3:
                if not self.udp:
                    # REP 7: command not supported (a proxy without UDP ASSOCIATE).
                    s.sendall(bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
                    return
                local = s.getsockname()[0]
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
                    relay.bind((local, 0))
                    s.sendall(b'\x05\x00\x00\x01' + socket.inet_aton(local) +
                              struct.pack('!H', relay.getsockname()[1]))
                    s.settimeout(None)
                    udp_relay(s, relay)
                return
            if host in ('1.1.1.1', 'cloudflare-dns.com') and port == 443:
                target = (self.doh, 443)
            else:
                target = ('127.0.0.1', self.origin)
            with socket.create_connection(target) as upstream:
                s.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
                vpn.relay(s, upstream)
        except (OSError, vpn.Failure):
            pass


class SOCKSB(SOCKS):
    """ISP proxy B (port 1081), another country: no UDP, origin 18083, DoH answers 93.184.216.35."""
    credentials = (b'qa-b', b'qa-b-password')
    origin, doh, udp = 18083, '127.0.0.2', False


class OriginB(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        body = b'ISP_TEST_ORIGIN_B\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class DNSB(DNS):
    answer_ip = '93.184.216.35'


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Direct(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'DIRECT\n')


# Stand-in for the Telegram Bot API (linux_checks adds it to TELEGRAM_NETS). It stays inside the
# internal subnet because Docker drops bridged packets to outside addresses on --internal networks.
subprocess.run(['ip', 'addr', 'add', '198.18.77.220/32', 'dev', 'eth0'], check=True)
threading.Thread(target=Server(('198.18.77.220', 443), Direct).serve_forever, daemon=True).start()
origin = http.server.ThreadingHTTPServer(('0.0.0.0', 18082), Origin)
origin_b = http.server.ThreadingHTTPServer(('127.0.0.1', 18083), OriginB)
# DoH is reached only through the fake SOCKS proxies, which connect to 127.0.0.1 / 127.0.0.2:443.
dns = http.server.ThreadingHTTPServer(('127.0.0.1', 443), DNS)
dns_b = http.server.ThreadingHTTPServer(('127.0.0.2', 443), DNSB)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/etc/letsencrypt/live/isp-vpn/fullchain.pem', '/etc/letsencrypt/live/isp-vpn/privkey.pem')
for server in (dns, dns_b):
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
for server in (origin, origin_b, dns, dns_b, Server(('0.0.0.0', 1081), SOCKSB)):
    threading.Thread(target=server.serve_forever, daemon=True).start()
Server(('0.0.0.0', 1080), SOCKS).serve_forever()
