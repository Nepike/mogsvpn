#!/usr/bin/env python3
"""Ubuntu 24.04: Marzban REALITY, local HTTPS, SOCKS egress, fail-closed nftables.

No credentials are embedded. `render` is an offline, unprivileged preview.
`install` is explicitly mutating and must be run by the server administrator.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import hashlib
import http.client
import http.server
import ipaddress
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import select
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

try:
    import fcntl
    import pwd
except ImportError:
    fcntl = pwd = None


SING_VERSION = "1.14.6"
XRAY_VERSION = "26.11.9"
REALITY_SNI = 'www.microsoft.com'
MARZBAN_IMAGE = "gozargah/marzban:v0.8.4"
BASE = Path("/opt/isp-vpn")
CONF = Path("/etc/isp-vpn")
STATE = Path("/var/lib/isp-vpn")
DATA = Path("/var/lib/marzban")
LIB = Path("/usr/local/lib/isp-vpn")
USER = "isp-egress"
CONTAINER = "isp-vpn-marzban"
UNITS = ("isp-vpn-guard", "isp-vpn-egress", "isp-vpn-web", "isp-vpn-marzban")
MANIFEST = STATE / "transaction.json"
ACCESS = STATE / "access.json"
RUNTIME = CONF / "runtime.json"
MODULES = ("isp_vpn.py", "management.py", "monitor.py")
# Marzban runs this pinned Xray core instead of the one bundled in its image.
XRAY_MOUNT = "/opt/isp-xray"
# Telegram Bot API (https://core.telegram.org/resources/cidr.txt). Alerts are the only
# direct egress: they must work exactly when the ISP proxy is down.
NOTIFY_USER = "isp-notify"
TELEGRAM_NETS = ("91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
                 "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "95.161.64.0/20",
                 "149.154.160.0/20", "185.76.151.0/24")


class Failure(RuntimeError):
    pass


def log(message):
    try:
        print(message, flush=True)
    except BrokenPipeError:
        # The reader went away (`| head`, `| grep -q`): finish the operation, drop further output.
        with contextlib.suppress(OSError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def call(args, *, input=None, check=True, timeout=90, env=None):
    """Capture output: never echo arguments or raw credential-bearing errors."""
    result = subprocess.run([str(x) for x in args], input=input,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, env=env)
    if check and result.returncode:
        if os.name == 'posix' and os.geteuid() == 0 and STATE.exists():
            with contextlib.suppress(OSError):
                fd = os.open(STATE / 'install-errors.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, 'ab') as stream:
                    stream.write((str(args[0]) + ' exit=' + str(result.returncode) + '\n').encode())
                    stream.write(result.stderr[-65536:] + b'\n')
        raise Failure("Command failed: %s (exit %s). See the root-only install log." %
                      (Path(str(args[0])).name, result.returncode))
    return result


def text(args, **kwargs):
    return call(args, **kwargs).stdout.decode("utf-8", "replace").strip()


def write(path, value, mode=0o600, gid=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value.encode() if isinstance(value, str) else value
    fd, temporary = tempfile.mkstemp(prefix=".isp-vpn-", dir=path.parent)
    try:
        if os.name != 'nt':
            os.fchmod(fd, mode)
        if gid is not None:
            os.fchown(fd, 0, gid)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def dump(path, value, **kwargs):
    write(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n", **kwargs)


def load(path):
    return json.loads(Path(path).read_text())


def validate_domain(domain):
    domain = domain.lower().rstrip(".")
    if len(domain) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise Failure("Use a DNS hostname, for example vpn.example.com")
    return domain


def recv_exact(conn, count):
    result = b""
    while len(result) < count:
        chunk = conn.recv(count - len(result))
        if not chunk:
            raise Failure("Proxy closed the connection")
        result += chunk
    return result


def open_socket(uid=None, kind=socket.SOCK_STREAM):
    """Create an IPv4 socket owned by `uid`: nftables `meta skuid` matches the socket owner."""
    previous = os.geteuid()
    try:
        if uid is not None and previous == 0:
            os.seteuid(uid)
        return socket.socket(socket.AF_INET, kind)
    finally:
        if os.geteuid() != previous:
            os.seteuid(previous)


def socks_auth(conn, proxy):
    conn.sendall(bytes([5, 1, 2]))
    if recv_exact(conn, 2) != bytes([5, 2]):
        raise Failure('SOCKS5 username/password authentication is unavailable')
    username, password = proxy['username'].encode(), proxy['password'].encode()
    if not 0 < len(username) < 256 or not 0 < len(password) < 256:
        raise Failure('SOCKS5 credentials must each contain 1..255 bytes')
    conn.sendall(bytes([1, len(username)]) + username + bytes([len(password)]) + password)
    if recv_exact(conn, 2) != bytes([1, 0]):
        raise Failure('ISP rejected the proxy credentials')


def socks_connect(proxy, host, port, timeout=20, uid=None):
    conn = open_socket(uid)
    try:
        conn.settimeout(timeout)
        conn.connect((proxy['host'], proxy['port']))
        socks_auth(conn, proxy)
        try:
            address = bytes([1]) + socket.inet_aton(host)
        except OSError:
            name = host.encode('idna')
            address = bytes([3, len(name)]) + name
        conn.sendall(bytes([5, 1, 0]) + address + struct.pack('!H', port))
        header = recv_exact(conn, 4)
        if header[0] != 5 or header[1] != 0:
            raise Failure('SOCKS5 CONNECT rejected (reply %s)' % header[1])
        count = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            count = recv_exact(conn, 1)[0]
        if count is None:
            raise Failure('Invalid SOCKS5 address type')
        recv_exact(conn, count + 2)
        return conn
    except Exception:
        conn.close()
        raise


def proxy_fetch(proxy, url, *, uid=None, limit=100_000_000, redirects=6):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username:
        raise Failure('Only HTTPS downloads without URL credentials are allowed')
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=30)
    raw = socks_connect(proxy, parsed.hostname, parsed.port or 443, uid=uid)
    conn.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=parsed.hostname)
    try:
        target = urllib.parse.urlunsplit(('', '', parsed.path or '/', parsed.query, ''))
        conn.request('GET', target, headers={'User-Agent': 'isp-vpn-installer/1'})
        response = conn.getresponse()
        if response.status in (301, 302, 303, 307, 308) and redirects:
            next_url = urllib.parse.urljoin(url, response.getheader('Location', ''))
            return proxy_fetch(proxy, next_url, uid=uid, limit=limit, redirects=redirects-1)
        if response.status != 200:
            raise Failure('HTTPS download failed for %s (HTTP %s)' % (parsed.hostname, response.status))
        data = response.read(limit + 1)
        if len(data) > limit:
            raise Failure('Download exceeded its size limit')
        return data
    finally:
        conn.close()


def probe(proxy, domain=None, expected_ip=None, uid=None):
    exit_ip = proxy_fetch(proxy, 'https://api.ipify.org', uid=uid, limit=128).decode().strip()
    ipaddress.ip_address(exit_ip)
    result = {'exit_ip': exit_ip}
    if domain:
        answers = {}
        for kind in ('A', 'AAAA'):
            url = 'https://dns.google/resolve?' + urllib.parse.urlencode({'name': domain, 'type': kind})
            data = json.loads(proxy_fetch(proxy, url, uid=uid, limit=65536))
            answers[kind] = [x['data'] for x in data.get('Answer', []) if x['type'] == (1 if kind == 'A' else 28)]
        if expected_ip not in answers['A']:
            raise Failure('The domain A record does not point to this server IPv4')
        if answers['AAAA']:
            raise Failure('Remove the domain AAAA record: native IPv6 is deliberately blocked in this release')
        result['dns'] = answers
    return result


def udp_rules(udp, block, allow):
    """UDP policy shared by Xray and sing-box: off, or on with QUIC (UDP/443) still blocked by default.

    Blocking QUIC makes browsers fall back to TCP, which is faster and steadier through a SOCKS5
    UDP relay; calls, games and other UDP go through the ISP."""
    udp = udp or {}
    if not udp.get('enabled'):
        return [block(None)]
    return ([] if udp.get('quic') else [block(443)]) + ([allow()] if allow else [])


def sing_config(proxy, udp=None):
    rules = udp_rules(udp, lambda port: dict({'network': 'udp', 'action': 'reject'},
                                             **({'port': port} if port else {})), None)
    return {
        'log': {'level': 'warn', 'timestamp': True},
        'dns': {
            'servers': [{'type': 'https', 'tag': 'doh', 'server': '1.1.1.1',
                         'server_port': 443, 'path': '/dns-query', 'detour': 'isp',
                         'tls': {'enabled': True, 'server_name': 'cloudflare-dns.com'}}],
            'final': 'doh', 'strategy': 'ipv4_only'},
        'inbounds': [
            {'type': 'mixed', 'tag': 'local-proxy', 'listen': '127.0.0.1', 'listen_port': 10808},
            {'type': 'redirect', 'tag': 'transparent', 'listen': '0.0.0.0', 'listen_port': 12345},
            {'type': 'direct', 'tag': 'dns', 'listen': '127.0.0.1', 'listen_port': 1053},
            {'type': 'direct', 'tag': 'docker-dns', 'listen': '0.0.0.0', 'listen_port': 1054}],
        'outbounds': [{'type': 'socks', 'tag': 'isp', 'server': proxy['host'],
                       'server_port': proxy['port'], 'version': '5',
                       'username': proxy['username'], 'password': proxy['password']}],
        'route': {'rules': [
            {'inbound': ['dns', 'docker-dns'], 'action': 'hijack-dns'},
            {'port': 53, 'action': 'hijack-dns'},
            {'ip_is_private': True, 'action': 'reject'}] + rules, 'final': 'isp'}
    }


def gateway_config(runtime):
    """sing-box config for the current runtime: ISP endpoint plus the UDP policy."""
    return sing_config(runtime['proxy'], runtime.get('udp'))


def xray_udp_rules(udp=None):
    return udp_rules(udp, lambda port: dict({'type': 'field', 'network': 'udp', 'outboundTag': 'BLOCK'},
                                            **({'port': str(port)} if port else {})),
                     lambda: {'type': 'field', 'network': 'udp', 'outboundTag': 'ISP'})


def apply_udp_routing(config, udp):
    """Replace only the managed UDP rules in an existing Xray config; panel edits stay untouched."""
    def managed(rule):
        return (rule.get('network') == 'udp' and rule.get('outboundTag') in ('BLOCK', 'ISP')
                and set(rule) <= {'type', 'network', 'port', 'outboundTag'}
                and str(rule.get('port', '443')) == '443')
    rules = config.setdefault('routing', {}).setdefault('rules', [])
    kept = [rule for rule in rules if not managed(rule)]
    first = next((i for i, rule in enumerate(rules) if managed(rule)), None)
    if first is None:
        position = next((i for i, rule in enumerate(kept) if rule.get('network') == 'tcp'), len(kept))
    else:
        position = sum(1 for rule in rules[:first] if not managed(rule))
    config['routing']['rules'] = kept[:position] + xray_udp_rules(udp) + kept[position:]
    return config


def xray_config(domain, private_key, short_ids, udp=None):
    return {
        'log': {'loglevel': 'warning'},
        'inbounds': [{'tag': 'vless', 'listen': '0.0.0.0', 'port': 443,
                      'protocol': 'vless', 'settings': {'clients': [], 'decryption': 'none'},
                      'streamSettings': {'network': 'tcp', 'security': 'reality',
                          'realitySettings': {'show': False, 'dest': '127.0.0.1:8443',
                                              'xver': 1, 'serverNames': [domain, REALITY_SNI],
                                              'privateKey': private_key, 'shortIds': short_ids}}}],
        'outbounds': [
            {'tag': 'BLOCK', 'protocol': 'blackhole'},
            {'tag': 'ISP', 'protocol': 'socks', 'settings': {'servers': [
                {'address': '127.0.0.1', 'port': 10808}]}},
            {'tag': 'DNS', 'protocol': 'dns', 'settings': {
                'network': 'udp', 'address': '127.0.0.1', 'port': 1053}}],
        'routing': {'domainStrategy': 'AsIs', 'rules': [
            {'type': 'field', 'network': 'tcp,udp', 'port': 53, 'outboundTag': 'DNS'},
            {'type': 'field', 'ip': ['geoip:private'], 'outboundTag': 'BLOCK'}] + xray_udp_rules(udp) + [
            {'type': 'field', 'network': 'tcp', 'outboundTag': 'ISP'}]}
    }


def parse_proxy(path):
    raw = Path(path).read_bytes()
    try:
        line = raw.decode('utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig').strip()
        auth, endpoint = line.rsplit('@', 1)
        username, password = auth.split(':', 1)
        host, port = endpoint.rsplit(':', 1)
        if '\n' in line or '\r' in line or not username or not password:
            raise ValueError()
        if not ipaddress.IPv4Address(host).is_global or not 0 < int(port) < 65536:
            raise ValueError()
        return {'host': host, 'port': int(port), 'username': username, 'password': password}
    except (UnicodeError, ValueError):
        raise Failure('Proxy file format: login:password@PUBLIC_IPV4:port') from None


def firewall_config(config):
    uid = int(config['uid'])
    ip = str(ipaddress.IPv4Address(config['proxy']['host']))
    port = int(config['proxy']['port'])
    ssh_ports = ', '.join(str(int(x)) for x in config['ssh_ports'])
    dhcp = ', '.join(str(ipaddress.IPv4Address(x)) for x in config.get('dhcp_servers', []) + ['255.255.255.255'])
    notify_allow = notify_return = udp_allow = ''
    udp = config.get('udp') or {}
    if udp.get('enabled'):
        # Client UDP: only the gateway UID, only to the ISP's UDP relay (ports are per association).
        relays = ', '.join(str(ipaddress.IPv4Address(x)) for x in udp['relays'])
        udp_allow = ('\n  meta skuid %d ip daddr { %s } meta l4proto udp accept comment "ISP UDP relay"'
                     % (uid, relays))
    if config.get('notify_uid') is not None:
        # The only direct egress: alert UID -> Telegram Bot API over HTTPS.
        nets = ', '.join(str(ipaddress.IPv4Network(x)) for x in TELEGRAM_NETS)
        rule = 'meta skuid %d ip daddr { %s } tcp dport 443' % (int(config['notify_uid']), nets)
        notify_allow = '\n  ' + rule + ' accept comment "Telegram alerts while the ISP is down"'
        notify_return = '\n  ' + rule + ' return'
    return f'''table inet isp_vpn_guard {{
 chain input {{
  type filter hook input priority 50; policy drop;
  ct state invalid drop
  iifname "lo" accept
  ct state established,related accept
  tcp dport {{ {ssh_ports}, 80, 443 }} accept
  iifname "docker*" tcp dport {{ 12345, 1054 }} accept
  iifname "br-*" tcp dport {{ 12345, 1054 }} accept
  iifname "docker*" udp dport 1054 accept
  iifname "br-*" udp dport 1054 accept
  udp sport 67 udp dport 68 accept
  icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept
 }}
 chain output {{
  type filter hook output priority 50; policy drop;
  ct state invalid drop
  oifname "lo" accept
  ip daddr 127.0.0.1 tcp dport {{ 12345, 1053 }} accept comment "OUTPUT DNAT is rerouted after this hook"
  ip daddr 127.0.0.1 udp dport 1053 accept
  oifname "docker*" ct direction reply ct status dnat tcp sport {{ 12345, 1054 }} accept
  oifname "br-*" ct direction reply ct status dnat tcp sport {{ 12345, 1054 }} accept
  oifname "docker*" ct direction reply ct status dnat udp sport 1054 accept
  oifname "br-*" ct direction reply ct status dnat udp sport 1054 accept
  meta l4proto tcp ct state established ct direction reply ct original proto-dst {{ {ssh_ports}, 80, 443 }} accept
  meta skuid {uid} ip daddr {ip} tcp dport {port} accept{udp_allow}{notify_allow}
  ip daddr {{ {dhcp} }} udp sport 68 udp dport 67 accept
  ip protocol icmp ct state related icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept
  ip6 daddr {{ fe80::/10, ff02::/16 }} icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept
  counter drop comment "No direct Internet egress"
 }}
 chain forward {{
  type filter hook forward priority 50; policy drop;
  counter drop comment "Container Internet must be redirected through the local gateway"
 }}
}}
table ip isp_vpn_redirect {{
 chain output {{
  type nat hook output priority -110; policy accept;
  ct direction reply return
  meta skuid {uid} return{notify_return}
  udp dport 53 redirect to :1053
  tcp dport 53 redirect to :1053
  fib daddr type local return
  meta l4proto tcp redirect to :12345
 }}
 chain docker_redirect {{
  udp dport 53 redirect to :1054
  tcp dport 53 redirect to :1054
  fib daddr type local return
  meta l4proto tcp redirect to :12345
 }}
 chain prerouting {{
  type nat hook prerouting priority -110; policy accept;
  iifname "docker*" jump docker_redirect
  iifname "br-*" jump docker_redirect
 }}
}}
'''



def nginx_config(domain, tls=True):
    secure = """
 server {
  listen 127.0.0.1:8443 ssl http2 proxy_protocol;
  server_name DOMAIN;
  set_real_ip_from 127.0.0.1;
  real_ip_header proxy_protocol;
  ssl_certificate /etc/letsencrypt/live/isp-vpn/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/isp-vpn/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_tickets off;
  add_header X-Content-Type-Options nosniff always;
  add_header Referrer-Policy no-referrer always;
  location = / { return 302 /dashboard/; }
  location = /api/admin/token {
   limit_req zone=login burst=8 nodelay;
   proxy_pass http://127.0.0.1:8000;
   include /etc/isp-vpn/proxy-headers.conf;
  }
  location / {
   proxy_pass http://127.0.0.1:8000;
   include /etc/isp-vpn/proxy-headers.conf;
   proxy_read_timeout 300;
   proxy_buffering off;
  }
 }
""".replace("DOMAIN", domain) if tls else ""
    return """
worker_processes auto;
pid /run/isp-vpn-nginx.pid;
# journald (journalctl -u isp-vpn-web): the stock logrotate script only signals the system nginx.
error_log stderr warn;
events { worker_connections 1024; }
http {
 include /etc/nginx/mime.types;
 access_log off;
 server_tokens off;
 limit_req_zone $binary_remote_addr zone=login:10m rate=6r/m;
 map $http_upgrade $connection_upgrade { default upgrade; '' close; }
 server {
  listen 0.0.0.0:80;
  server_name DOMAIN;
  location ^~ /.well-known/acme-challenge/ { root /var/lib/isp-vpn-acme; }
  location / { return 301 https://DOMAIN$request_uri; }
 }
SECURE
}
""".replace("DOMAIN", domain).replace("SECURE", secure)


PROXY_HEADERS = """
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
"""


def compose_config(image, environment=None, xray_dir=None):
    compose = {"services": {"marzban": {
        "image": image, "pull_policy": "never", "container_name": CONTAINER,
        "network_mode": "host", "restart": "no",
        "environment": {key: value.replace('$', '$$') for key, value in (environment or {}).items()},
        "volumes": ["/var/lib/marzban:/var/lib/marzban"],
        "cap_drop": ["ALL"], "cap_add": ["NET_BIND_SERVICE"],
        "security_opt": ["no-new-privileges:true"],
        "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}
    }}}
    if xray_dir:
        use_xray(compose, xray_dir)
    return json.dumps(compose, indent=2)


def use_xray(compose, xray_dir):
    """Mount a pinned Xray core read-only and point Marzban at it; None restores the image's core."""
    service = compose["services"]["marzban"]
    environment = service.setdefault("environment", {})
    volumes = [x for x in service.get("volumes", []) if x.split(":")[1:2] != [XRAY_MOUNT]]
    if xray_dir is None:
        environment.pop("XRAY_EXECUTABLE_PATH", None)
        environment.pop("XRAY_ASSETS_PATH", None)
    else:
        environment.update(XRAY_EXECUTABLE_PATH=XRAY_MOUNT + "/xray", XRAY_ASSETS_PATH=XRAY_MOUNT)
        volumes.append("%s:%s:ro" % (Path(xray_dir).as_posix(), XRAY_MOUNT))
    service["volumes"] = volumes
    return compose


def test_xray(image, xray_dir, config):
    """Validate a server config with the exact Xray binary Marzban will run (None: the image's core)."""
    args = ["docker", "run", "--rm", "-i", "--network", "none"]
    if xray_dir is None:
        args += ["--entrypoint", "/usr/local/bin/xray"]
    else:
        args += ["--mount", "type=bind,src=%s,dst=%s,readonly" % (xray_dir, XRAY_MOUNT),
                 "-e", "XRAY_LOCATION_ASSET=" + XRAY_MOUNT, "--entrypoint", XRAY_MOUNT + "/xray"]
    call(args + [image, "run", "-test", "-config", "stdin:"], input=json.dumps(config).encode(), timeout=120)


def unit_configs():
    return {
        "isp-vpn-guard.service": """[Unit]
Description=Persistent ISP-only egress guard
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target docker.service isp-vpn-egress.service
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/isp-vpn firewall apply
RemainAfterExit=yes
# Deliberately no ExecStop: stopping a service must not open the Internet.

[Install]
WantedBy=multi-user.target
""",
        "isp-vpn-egress.service": """[Unit]
Description=ISP proxy gateway
Requires=isp-vpn-guard.service
After=isp-vpn-guard.service network-online.target
Wants=network-online.target

[Service]
User=isp-egress
Group=isp-egress
ExecStart=/usr/local/bin/isp-sing-box run -c /etc/isp-vpn/sing-box.json
Restart=always
RestartSec=3
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
""",
        "isp-vpn-web.service": """[Unit]
Description=Local HTTPS frontend and ACME for Marzban
Requires=isp-vpn-guard.service
After=isp-vpn-guard.service network-online.target

[Service]
Type=simple
ExecStartPre=/usr/sbin/nginx -t -c /etc/isp-vpn/nginx.conf
ExecStart=/usr/sbin/nginx -c /etc/isp-vpn/nginx.conf -g "daemon off;"
ExecReload=/usr/sbin/nginx -s reload -c /etc/isp-vpn/nginx.conf
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
""",
        "isp-vpn-marzban.service": """[Unit]
Description=Marzban managed VPN
Requires=docker.service isp-vpn-guard.service
Wants=isp-vpn-egress.service isp-vpn-web.service
After=docker.service isp-vpn-guard.service isp-vpn-egress.service isp-vpn-web.service

[Service]
Type=simple
WorkingDirectory=/opt/isp-vpn
ExecStart=/usr/bin/docker compose -f /opt/isp-vpn/compose.json up --no-color --no-build
ExecStop=/usr/bin/docker compose -f /opt/isp-vpn/compose.json stop -t 20
Restart=always
RestartSec=5
TimeoutStartSec=180
TimeoutStopSec=45

[Install]
WantedBy=multi-user.target
"""
    }

def relay(left, right):
    left.settimeout(None)
    right.settimeout(None)
    while True:
        ready, _, _ = select.select([left, right], [], [], 120)
        if not ready:
            return
        for source in ready:
            data = source.recv(65536)
            if not data:
                return
            (right if source is left else left).sendall(data)


class BootstrapProxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        try:
            host, port = self.path.rsplit(":", 1)
            with socks_connect(self.server.proxy, host, int(port)) as upstream:
                self.send_response(200, "Connection established")
                self.end_headers()
                relay(self.connection, upstream)
        except Exception:
            with contextlib.suppress(Exception):
                self.send_error(502, "ISP connection failed")
        self.close_connection = True

    def do_GET(self):
        try:
            target = urllib.parse.urlsplit(self.path)
            if target.scheme != "http" or not target.hostname:
                self.send_error(400)
                return
            with socks_connect(self.server.proxy, target.hostname, target.port or 80) as upstream:
                path = urllib.parse.urlunsplit(("", "", target.path or "/", target.query, ""))
                headers = [f"{self.command} {path} HTTP/1.1", f"Host: {target.netloc}", "Connection: close"]
                for key, value in self.headers.items():
                    if key.lower() not in ("host", "connection", "proxy-connection", "proxy-authorization"):
                        headers.append(f"{key}: {value}")
                upstream.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("latin-1"))
                relay(self.connection, upstream)
        except Exception:
            with contextlib.suppress(Exception):
                self.send_error(502, "ISP connection failed")
        self.close_connection = True

    do_HEAD = do_GET


def bootstrap_proxy():
    settings = json.load(sys.stdin)
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(settings["gid"])
        os.setuid(settings["uid"])
    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    server = Server(("127.0.0.1", 18080), BootstrapProxy)
    server.proxy = settings["proxy"]
    server.serve_forever()


@contextlib.contextmanager
def bootstrap_service(proxy, uid, gid):
    process = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "bootstrap-proxy"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    process.stdin.write(json.dumps({"proxy": proxy, "uid": uid, "gid": gid}).encode())
    process.stdin.close()
    try:
        for _ in range(30):
            if process.poll() is not None:
                raise Failure("Bootstrap proxy did not start")
            try:
                with socket.create_connection(("127.0.0.1", 18080), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise Failure("Bootstrap proxy startup timed out")
        yield
    finally:
        process.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=5)
        if process.poll() is None:
            process.kill()


def install_packages(proxy, uid, gid):
    policy = Path("/usr/sbin/policy-rc.d")
    previous = policy.read_bytes() if policy.exists() else None
    previous_mode = stat.S_IMODE(policy.stat().st_mode) if policy.exists() else 0o755
    if policy.is_symlink():
        raise Failure("Custom policy-rc.d symlink found; refusing to replace it")
    # Inhibit package postinst restarts; existing Docker containers remain running.
    write(policy, "#!/bin/sh\nexit 101\n", 0o755)
    try:
        with bootstrap_service(proxy, uid, gid):
            options = ["-o", "Acquire::http::Proxy=http://127.0.0.1:18080",
                       "-o", "Acquire::https::Proxy=http://127.0.0.1:18080",
                       "-o", "Acquire::Retries=2"]
            env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
            call(["apt-get", *options, "update"], timeout=600, env=env)
            packages = ["ca-certificates", "curl", "iproute2", "openssl", "openssh-server", "nftables", "nginx", "certbot",
                        "docker.io", "docker-compose-v2", "fail2ban"]
            # Do not mix Ubuntu's docker.io packages with an existing Docker CE.
            if shutil.which("docker"):
                packages.remove("docker.io")
                if call(["docker", "compose", "version"], check=False).returncode == 0:
                    packages.remove("docker-compose-v2")
                else:
                    raise Failure("Existing Docker needs the Compose v2 plugin; no engine replacement was attempted")
            call(["apt-get", *options, "install", "-y", "--no-install-recommends", *packages],
                 timeout=1200, env=env)
    finally:
        if previous is None:
            policy.unlink(missing_ok=True)
        else:
            write(policy, previous, previous_mode)


def github_asset(proxy, uid, repo, tag, name):
    """Download one release asset and verify it against the SHA256 published by GitHub."""
    api = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    release = json.loads(proxy_fetch(proxy, api, uid=uid, limit=2_000_000))
    assets = [x for x in release["assets"] if x["name"] == name]
    if len(assets) != 1:
        raise Failure("Pinned release asset was not found: %s" % name)
    digest = assets[0].get("digest") or ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise Failure("GitHub did not provide the release SHA256; refusing an unverified binary")
    archive = proxy_fetch(proxy, assets[0]["browser_download_url"], uid=uid)
    if hashlib.sha256(archive).hexdigest() != digest.split(":", 1)[1]:
        raise Failure("Release archive checksum mismatch: %s" % name)
    return archive


def download_sing(proxy, uid):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if arch is None:
        raise Failure("Only amd64 and arm64 Ubuntu are supported")
    archive = github_asset(proxy, uid, "SagerNet/sing-box", "v" + SING_VERSION,
                           f"sing-box-{SING_VERSION}-linux-{arch}.tar.gz")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        matches = [m for m in package.getmembers()
                   if m.isfile() and m.name == f"sing-box-{SING_VERSION}-linux-{arch}/sing-box"]
        if len(matches) != 1:
            raise Failure("Unexpected sing-box archive contents")
        executable = package.extractfile(matches[0]).read()
    write("/usr/local/bin/isp-sing-box", executable, 0o755)
    version = text(["/usr/local/bin/isp-sing-box", "version"])
    if f"version {SING_VERSION}" not in version:
        raise Failure("Installed sing-box version did not match the pin")


def xray_dir():
    return LIB / ("xray-" + XRAY_VERSION)


# Marzban 0.8.4 parses the pre-25.x `xray x25519` output ("Private key:/Public key:") at startup;
# newer cores print "PrivateKey:/Password (PublicKey):". Everything else goes straight to the core.
XRAY_SHIM = r'''#!/bin/sh
core="$(dirname "$0")/xray-core"
if [ "$1" = "x25519" ]; then
    out=$("$core" "$@") || exit $?
    printf '%s\n' "$out" | sed -e 's/^PrivateKey: /Private key: /' \
        -e 's/^Password (PublicKey): /Public key: /' -e '/^Hash32: /d'
    exit 0
fi
exec "$core" "$@"
'''


def download_xray(proxy, uid):
    """Install the pinned Xray core (binary + geo data) into a versioned directory."""
    target = xray_dir()
    shim = target / "xray"
    if (target / "xray-core").exists() and shim.exists() and shim.read_text(errors="replace") == XRAY_SHIM:
        version = call([target / "xray", "version"], check=False).stdout.decode(errors="replace")
        if version.startswith("Xray %s " % XRAY_VERSION):
            return target
    arch = {"x86_64": "linux-64", "aarch64": "linux-arm64-v8a"}.get(platform.machine())
    if arch is None:
        raise Failure("Only amd64 and arm64 Ubuntu are supported")
    archive = github_asset(proxy, uid, "XTLS/Xray-core", "v" + XRAY_VERSION, f"Xray-{arch}.zip")
    staging = LIB / (".xray-" + secrets.token_hex(4))
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            for name, target_name, mode in (("xray", "xray-core", 0o755), ("geoip.dat", "geoip.dat", 0o644),
                                            ("geosite.dat", "geosite.dat", 0o644)):
                try:
                    write(staging / target_name, package.read(name), mode)
                except KeyError:
                    raise Failure("Unexpected Xray archive contents") from None
        write(staging / "xray", XRAY_SHIM, 0o755)
        version = text([staging / "xray", "version"])
        if not version.startswith("Xray %s " % XRAY_VERSION):
            raise Failure("Downloaded Xray version did not match the pin")
        os.chmod(staging, 0o755)
        if target.exists():
            shutil.rmtree(target)
        os.replace(staging, target)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return target


def remove_old_xray():
    for path in LIB.glob("xray-*"):
        if path.is_dir() and path != xray_dir():
            shutil.rmtree(path)

def is_active(unit):
    return call(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0



def snapshot(legacy):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + '-' + secrets.token_hex(3)
    backup = Path("/var/backups/isp-vpn") / stamp
    backup.mkdir(mode=0o700, parents=True)
    info = {
        'backup': str(backup), 'status': 'preparing', 'legacy': legacy,
        'had_data': DATA.exists(), 'ufw_active': False,
        'nginx_active': is_active('nginx'),
        'nginx_enabled': call(['systemctl', 'is-enabled', '--quiet', 'nginx'], check=False).returncode == 0,
        'jail_existed': Path('/etc/fail2ban/jail.d/isp-vpn.local').exists()
    }
    info['nftables_enabled'] = call(['systemctl', 'is-enabled', '--quiet', 'nftables'], check=False).returncode == 0
    info['nftables_masked'] = text(['systemctl', 'is-enabled', 'nftables'], check=False) == 'masked'
    info['docker_active'] = is_active('docker')
    info['certbot_timer_active'] = is_active('certbot.timer')
    info['certbot_timer_enabled'] = call(['systemctl', 'is-enabled', '--quiet', 'certbot.timer'], check=False).returncode == 0
    info['network_active'] = [x for x in ('systemd-networkd', 'NetworkManager', 'networking') if is_active(x)]
    info['network_dropins'] = {}
    for name in ('systemd-networkd.service', 'NetworkManager.service', 'networking.service'):
        dropin = Path('/etc/systemd/system') / (name + '.d/90-isp-vpn-guard.conf')
        info['network_dropins'][str(dropin)] = dropin.read_text() if dropin.exists() else None
    if shutil.which('ufw'):
        info['ufw_active'] = 'Status: active' in text(['ufw', 'status'], check=False)
    jail = Path('/etc/fail2ban/jail.d/isp-vpn.local')
    if jail.exists():
        shutil.copy2(jail, backup / 'fail2ban-jail')
    dump(MANIFEST, info)
    return info


def discover_legacy():
    if not shutil.which('docker'):
        return []
    result = call(['docker', 'ps', '-aq'], check=False)
    if result.returncode:
        return []
    ids = result.stdout.decode().split()
    if not ids:
        return []
    objects = json.loads(text(['docker', 'inspect', *ids]))
    found = []
    for obj in objects:
        if 'marzban' in obj['Config'].get('Image', '').lower() or 'marzban' in obj.get('Name', '').lower():
            if obj['Name'].lstrip('/') == CONTAINER:
                raise Failure('Managed Marzban container already exists; use status or rollback')
            mounts = obj.get('Mounts', [])
            if not any(m.get('Source') == str(DATA) and m.get('Destination') == str(DATA) for m in mounts):
                raise Failure('Existing Marzban uses a different data directory; refusing automatic migration')
            found.append({'id': obj['Id'], 'image': obj['Image'], 'name': obj['Name'],
                          'env': obj['Config'].get('Env', []),
                          'restart': obj['HostConfig']['RestartPolicy']['Name'],
                          'running': obj['State']['Running']})
    if len(found) > 1:
        raise Failure('Multiple Marzban containers found; refusing an ambiguous migration')
    return found


def save_manifest(info):
    dump(MANIFEST, info)


def systemd(action, *units, check=True):
    return call(['systemctl', action, *units], check=check, timeout=180)


def arm_rollback(minutes):
    systemd('stop', 'isp-vpn-rollback.timer', 'isp-vpn-rollback.service', check=False)
    call(['systemd-run', '--collect', '--unit=isp-vpn-rollback', '--on-active=%sm' % minutes,
          '/usr/local/bin/isp-vpn', 'rollback', '--automatic'], timeout=30)


def firewall_apply(check_only=False):
    config = load(RUNTIME)
    prefix = ''
    for family, table in [('inet', 'isp_vpn_guard'), ('ip', 'isp_vpn_redirect')]:
        if call(['nft', 'list', 'table', family, table], check=False).returncode == 0:
            prefix += 'delete table %s %s\n' % (family, table)
    rules = (prefix + firewall_config(config)).encode()
    call(['nft', '-c', '-f', '-'], input=rules)
    if not check_only:
        call(['nft', '-f', '-'], input=rules)

def backup_data(info):
    for item in info["legacy"]:
        call(["docker", "update", "--restart=no", item["id"]])
        if item["running"]:
            call(["docker", "stop", "-t", "30", item["id"]], timeout=60)
    backup = Path(info["backup"])
    if DATA.exists() and not info.get('data_backed_up'):
        if DATA.is_symlink():
            raise Failure("Marzban data directory must not be a symlink")
        shutil.copytree(DATA, backup / "marzban-data", symlinks=True)
    info["data_backed_up"] = True
    save_manifest(info)
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)


def choose_image(info):
    if info["legacy"]:
        image = info["legacy"][0]["image"]
    else:
        call(["docker", "pull", MARZBAN_IMAGE], timeout=900)
        image = text(["docker", "image", "inspect", MARZBAN_IMAGE, "--format", "{{.Id}}"])
    objects = json.loads(text(["docker", "image", "inspect", image]))
    digests = objects[0].get("RepoDigests") or []
    return next((x for x in digests if "marzban@" in x), image)


def create_keys():
    previous = {}
    path = DATA / "xray_config.json"
    if path.exists():
        try:
            previous = load(path)
        except (ValueError, OSError):
            raise Failure("Existing Xray base config is not valid JSON; migration stopped") from None
    for inbound in previous.get("inbounds", []):
        settings = inbound.get("streamSettings", {}).get("realitySettings", {})
        if settings.get("privateKey"):
            return settings["privateKey"], settings.get("shortIds") or [secrets.token_hex(8)]
    private = call(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"]).stdout
    if len(private) != 48 or private[-34:-32] != b"\x04\x20":
        raise Failure("Unexpected OpenSSL X25519 key encoding")
    return base64.urlsafe_b64encode(private[-32:]).decode().rstrip("="), [secrets.token_hex(8)]


def prepare_environment(info, domain):
    excluded = {"PATH", "HOME", "HOSTNAME", "PYTHON_VERSION", "PYTHON_SHA256", "LANG",
                "GPG_KEY", "PYTHON_PIP_VERSION", "PYTHON_SETUPTOOLS_VERSION"}
    environment = {}
    if info["legacy"]:
        for entry in info["legacy"][0].get("env", []):
            key, sep, value = entry.partition("=")
            if sep and key not in excluded:
                environment[key] = value
    environment.update({
        "UVICORN_HOST": "127.0.0.1", "UVICORN_PORT": "8000",
        "XRAY_JSON": "/var/lib/marzban/xray_config.json",
        "SQLALCHEMY_DATABASE_URL": "sqlite:////var/lib/marzban/db.sqlite3",
        "XRAY_SUBSCRIPTION_URL_PREFIX": f"https://{domain}",
        "XRAY_SUBSCRIPTION_PATH": "sub", "SUB_UPDATE_INTERVAL": "6",
        "SUB_PROFILE_TITLE": "Personal ISP VPN", "DOCS": "false", "DEBUG": "false",
        "PYTHONDONTWRITEBYTECODE": "1"
    })
    for key in ("UVICORN_UDS", "UVICORN_SSL_CERTFILE", "UVICORN_SSL_KEYFILE", "SUDO_USERNAME", "SUDO_PASSWORD"):
        environment.pop(key, None)
    if info["legacy"]:
        database = next((x.partition("=")[2] for x in info["legacy"][0]["env"]
                         if x.startswith("SQLALCHEMY_DATABASE_URL=")), "")
        if database and not database.startswith("sqlite:"):
            raise Failure("External Marzban databases need an explicit migration; refusing to replace them")
        if database and database not in ("sqlite:////var/lib/marzban/db.sqlite3", "sqlite:///db.sqlite3"):
            raise Failure("Nonstandard SQLite path found; refusing to use a different database silently")
    for key, value in environment.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or "\n" in value or "\r" in value:
            raise Failure("Environment contains a multiline or invalid entry; migration stopped")
    write(BASE / "marzban.env", "\n".join(f"{key}={value}" for key, value in sorted(environment.items())) + "\n")
    return environment


def install_control():
    BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    CONF.mkdir(mode=0o750, parents=True, exist_ok=True)
    LIB.mkdir(mode=0o755, parents=True, exist_ok=True)
    for name in MODULES:
        source = Path(__file__).with_name(name)
        if source.exists():
            write(LIB / name, source.read_bytes(), 0o644)
    shutil.rmtree(LIB / "__pycache__", ignore_errors=True)
    write("/usr/local/bin/isp-vpn",
          '#!/bin/sh\nexec /usr/bin/python3 /usr/local/lib/isp-vpn/isp_vpn.py "$@"\n', 0o755)


def install_units():
    for name, value in unit_configs().items():
        write(Path("/etc/systemd/system") / name, value, 0o644)
    write("/etc/systemd/system/isp-vpn-renew.service", """[Unit]
Description=Renew ISP VPN HTTPS certificate through the ISP gateway
Requires=isp-vpn-egress.service isp-vpn-web.service
After=isp-vpn-egress.service isp-vpn-web.service

[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --cert-name isp-vpn --quiet --deploy-hook "/usr/local/bin/isp-vpn reload-web"
""", 0o644)
    write("/etc/systemd/system/isp-vpn-renew.timer", """[Unit]
Description=Check ISP VPN certificate renewal twice daily

[Timer]
OnCalendar=*-*-* 04,16:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
""", 0o644)
    write("/etc/systemd/system/isp-vpn-monitor.service", """[Unit]
Description=ISP VPN health check and Telegram alerts
After=isp-vpn-egress.service isp-vpn-web.service isp-vpn-marzban.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/isp-vpn monitor
TimeoutStartSec=170
Nice=10
""", 0o644)
    write("/etc/systemd/system/isp-vpn-monitor.timer", """[Unit]
Description=Run the ISP VPN health check every 2 minutes

[Timer]
OnBootSec=3min
OnUnitActiveSec=2min
AccuracySec=15s

[Install]
WantedBy=timers.target
""", 0o644)
    systemd("daemon-reload")


def tls_certificate(domain, email):
    args = ["certbot", "certonly", "--webroot", "-w", '/var/lib/isp-vpn-acme',
            "--cert-name", "isp-vpn", "-d", domain, "--non-interactive",
            "--agree-tos", "--preferred-challenges", "http", "--keep-until-expiring",
            "--deploy-hook", "/usr/local/bin/isp-vpn reload-web"]
    args += ["--email", email] if email else ["--register-unsafely-without-email"]
    call(args, timeout=300)
    write(CONF / "nginx.conf", nginx_config(domain, tls=True), 0o644)
    call(["nginx", "-t", "-c", str(CONF / "nginx.conf")])
    systemd("restart", "isp-vpn-web")


def api(method, path, value=None, token=None, form=False):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if value is not None:
        data = (urllib.parse.urlencode(value) if form else json.dumps(value)).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    request = urllib.request.Request("http://127.0.0.1:8000" + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=15) as response:
        return json.load(response)

def configure_accounts(args):
    for _ in range(60):
        try:
            api("GET", "/api/admin")
        except urllib.error.HTTPError as error:
            if error.code == 401:
                break
        except (OSError, ValueError):
            pass
        time.sleep(1)
    password = secrets.token_urlsafe(30)
    admin_code = """
import json,sys
from app.db import GetDB,crud
from app.models.admin import AdminCreate
data=json.load(sys.stdin)
with GetDB() as db:
    if crud.get_admin(db,data['username']):
        print('ISP_ADMIN_EXISTS')
        sys.exit(23)
    crud.create_admin(db,AdminCreate(username=data['username'],password=data['password'],is_sudo=True))
print('ISP_ADMIN_CREATED')
"""
    result = call(["docker", "exec", "-i", CONTAINER, "python3", "-c", admin_code],
                  input=json.dumps({"username": args.admin_user, "password": password}).encode(), check=False)
    if result.returncode == 23:
        raise Failure("The requested admin username already exists; choose a new --admin-user to preserve its password")
    if result.returncode:
        raise Failure("Could not create the panel administrator")
    token = api("POST", "/api/admin/token", {"username": args.admin_user, "password": password}, form=True)["access_token"]
    hosts = api("GET", "/api/hosts", token=token)
    hosts['vless'] = subscription_hosts(args.domain)
    api("PUT", "/api/hosts", hosts, token=token)
    try:
        user = api("GET", "/api/user/" + urllib.parse.quote(args.vpn_user), token=token)
        if "vless" not in user.get("proxies", {}) or user.get("status") != "active":
            raise Failure("Existing VPN username is incompatible; choose a new --vpn-user")
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        user = api("POST", "/api/user", {
            "username": args.vpn_user, "status": "active", "expire": 0, "data_limit": 0,
            "proxies": {"vless": {"flow": "xtls-rprx-vision"}},
            "inbounds": {"vless": ["vless"]}}, token=token)
    access = {"panel": f"https://{args.domain}/dashboard/", "admin_user": args.admin_user,
              "admin_password": password, "subscription": user["subscription_url"],
              "vpn_user": args.vpn_user}
    dump(ACCESS, access)
    return user


def subscription_hosts(domain):
    address = load(RUNTIME)['server_ip'] if RUNTIME.exists() else domain
    return [{'remark': 'Personal ISP VPN', 'address': address, 'port': 443,
             'sni': REALITY_SNI, 'security': 'inbound_default',
             'alpn': '', 'fingerprint': 'chrome', 'allowinsecure': False}]


def public_key(private_key):
    raw = base64.urlsafe_b64decode(private_key + "=" * (-len(private_key) % 4))
    der = bytes.fromhex("302e020100300506032b656e04220420") + raw
    public = call(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der).stdout
    if len(public) != 44:
        raise Failure("Could not derive the REALITY public key")
    return base64.urlsafe_b64encode(public[-32:]).decode().rstrip("=")


def client_config(domain, user, private_key, short_id):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": 18081, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}},
                     {"listen": "127.0.0.1", "port": 18053, "protocol": "dokodemo-door",
                      "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "127.0.0.1", "port": 443,
            "users": [{"id": str(user["proxies"]["vless"]["id"]), "encryption": "none",
                       "flow": user["proxies"]["vless"].get("flow", "")}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                "realitySettings": {"serverName": REALITY_SNI, "fingerprint": "chrome",
                                    "publicKey": public_key(private_key), "shortId": short_id}}}]
    }


def curl_ip(proxy=None):
    args = ["curl", "-q", "-4", "--noproxy", "localhost" if proxy else "*",
            "--connect-timeout", "5", "--max-time", "20", "--fail", "--silent", "--show-error"]
    if proxy:
        args += ["--proxy", proxy]
    args += ["https://api.ipify.org"]
    result = text(args, timeout=25)
    ipaddress.ip_address(result)
    return result


def check_vless_dns():
    nonce = secrets.token_bytes(2)
    question = b'\x07example\x03com\x00\x00\x01\x00\x01'
    packet = nonce + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
        conn.settimeout(15)
        conn.sendto(packet, ('127.0.0.1', 18053))
        reply = conn.recv(4096)
    if reply[:2] != nonce or len(reply) < 12 or struct.unpack('!H', reply[6:8])[0] < 1:
        raise Failure('DNS over VLESS did not return an A record')


def https_check(domain, path, expected):
    code = text(["curl", "-q", "--noproxy", "*", "--resolve", f"{domain}:443:127.0.0.1",
                 "--max-time", "15", "--silent", "--show-error", "--output", "/dev/null",
                 "--write-out", "%{http_code}", f"https://{domain}{path}"])
    if int(code) not in expected:
        label = '/sub/[REDACTED]' if '/sub/' in path else path
        hint = ' Select an existing VPN user with: isp-vpn user select USERNAME' if '/sub/' in path and code == '404' else ''
        raise Failure('Local HTTPS check failed for %s (HTTP %s).%s' % (label, code, hint))


def verify(config, user=None, key=None, short_id=None, destructive_tests=False):
    expected = config["expected_exit"]
    if curl_ip("socks5h://127.0.0.1:10808") != expected or curl_ip() != expected:
        raise Failure("Server egress IP does not match the verified ISP exit IP")
    https_check(config["domain"], "/dashboard/", {200})
    https_check(config["domain"], "/api/system", {401})
    https_check(config["domain"], "/docs", {404})
    if ACCESS.exists():
        access = load(ACCESS)
        path = urllib.parse.urlsplit(access["subscription"]).path
        https_check(config["domain"], path, {200})
    if user is not None:
        # The test client uses the same core as the server: Xray >= 25.5 rejects older REALITY clients.
        spawn = """
import json,os,subprocess,sys
cfg=json.load(sys.stdin)
core=os.environ.get('XRAY_EXECUTABLE_PATH','/usr/local/bin/xray')
p=subprocess.Popen([core,'run','-config','stdin:'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
p.stdin.write(json.dumps(cfg).encode());p.stdin.close()
print(p.pid,flush=True)
"""
        pid = text(["docker", "exec", "-i", CONTAINER, "python3", "-c", spawn],
                   input=json.dumps(client_config(config["domain"], user, key, short_id)).encode())
        if not pid.isdigit():
            raise Failure("VLESS test client did not start")
        try:
            time.sleep(2)
            if curl_ip("socks5h://127.0.0.1:18081") != expected:
                raise Failure("VLESS end-to-end egress test failed")
            check_vless_dns()
        finally:
            call(["docker", "exec", CONTAINER, "python3", "-c",
                  "import os,signal,sys;os.kill(int(sys.argv[1]),signal.SIGTERM)", pid], check=False)
    if destructive_tests:
        log("Checking fail-closed behavior: gateway down, then redirect rules removed.")
        systemd("stop", "isp-vpn-egress")
        try:
            if call(["curl", "-q", "-4", "--noproxy", "*", "--connect-timeout", "2",
                     "--max-time", "4", "--resolve", "one.one.one.one:443:1.1.1.1",
                     "--fail", "--silent", "https://one.one.one.one/"], check=False, timeout=6).returncode == 0:
                raise Failure("Kill switch failed while the gateway was stopped")
        finally:
            systemd("start", "isp-vpn-egress")
        call(["nft", "delete", "table", "ip", "isp_vpn_redirect"])
        try:
            try:
                with socket.create_connection(("1.1.1.1", 443), timeout=2):
                    pass
            except OSError:
                pass
            else:
                raise Failure("Guard failed: a direct TCP socket succeeded without redirect rules")
        finally:
            firewall_apply()
        if curl_ip() != expected:
            raise Failure("Gateway did not recover after kill-switch tests")
    udp = "disabled"
    if (config.get("udp") or {}).get("enabled"):
        import management
        management.local_udp_check(sys.modules[__name__])
        udp = "passed"
    return {"server_egress": "passed", "https_and_auth": "passed",
            "subscription": "passed", "vless": "passed" if user else "not-repeated",
            "kill_switch": "passed" if destructive_tests else "not-repeated", "udp": udp}


def compose_xray_dir(compose):
    """The pinned Xray directory mounted by compose.json, or None for the image's own core."""
    service = compose["services"]["marzban"]
    if "XRAY_EXECUTABLE_PATH" not in service.get("environment", {}):
        return None
    for volume in service.get("volumes", []):
        parts = volume.split(":")
        if parts[1:2] == [XRAY_MOUNT]:
            return Path(parts[0])
    return None

def rollback(automatic=False, allow_direct=False):
    if not MANIFEST.exists():
        raise Failure("No installation transaction exists")
    info = load(MANIFEST)
    if automatic and info.get('status') not in ('preparing', 'pending'):
        return
    if info.get('status') == 'rolled-back':
        log("Already rolled back.")
        return
    pid = info.get('installer_pid')
    if pid and pid != os.getpid() and info.get('status') == 'preparing':
        try:
            start = Path('/proc/%s/stat' % pid).read_text().split()[21]
            if start == info.get('installer_start'):
                os.kill(pid, signal.SIGKILL)
        except (OSError, IndexError):
            pass
    keep_guard = bool(info.get('guard_activated')) and not allow_direct
    systemd("stop", "isp-vpn-rollback.timer", "isp-vpn-renew.timer", "isp-vpn-renew.service", check=False)
    for unit in ("isp-vpn-marzban", "isp-vpn-web"):
        systemd("stop", unit, check=False)
    if not keep_guard:
        systemd("stop", "isp-vpn-egress", check=False)
    if shutil.which('docker'):
        call(["docker", "rm", "-f", CONTAINER], check=False)
    backup = Path(info["backup"])
    if info.get("data_backed_up") and info.get('status') != 'recovery':
        if DATA.exists():
            displaced = STATE / ("failed-data-" + secrets.token_hex(6))
            shutil.move(str(DATA), str(displaced))
        if info["had_data"]:
            shutil.copytree(backup / "marzban-data", DATA, symlinks=True)
    jail = Path("/etc/fail2ban/jail.d/isp-vpn.local")

    if info.get("jail_existed"):
        shutil.copy2(backup / "fail2ban-jail", jail)
    else:
        jail.unlink(missing_ok=True)
    if keep_guard:
        firewall_apply()
        systemd('enable', 'isp-vpn-guard', 'isp-vpn-egress')
        systemd('start', 'isp-vpn-guard', 'isp-vpn-egress')
    else:
        if info.get("ufw_active") and shutil.which('ufw'):
            call(["ufw", "--force", "enable"], check=False)
        if shutil.which('nft'):
            for family, table in [('ip', 'isp_vpn_redirect'), ('inet', 'isp_vpn_guard')]:
                call(['nft', 'delete', 'table', family, table], check=False)
        for name, previous in info.get('network_dropins', {}).items():
            if previous is None:
                Path(name).unlink(missing_ok=True)
            else:
                write(name, previous, 0o644)
        if not info.get('nftables_masked'):
            systemd('unmask', 'nftables', check=False)
        if info.get('nftables_enabled'):
            systemd('enable', 'nftables', check=False)
        systemd('disable', 'isp-vpn-guard', 'isp-vpn-egress', check=False)
        systemd('daemon-reload', check=False)
        systemd('stop', 'isp-vpn-guard', check=False)
        for unit in info.get('network_active', []):
            systemd('start', unit, check=False)
    if info.get('docker_active'):
        systemd('start', 'docker', check=False)
    for legacy in info['legacy']:
        call(['docker', 'update', '--restart=' + (legacy['restart'] or 'no'), legacy['id']], check=False)
        if legacy['running']:
            call(['docker', 'start', legacy['id']], check=False)
    systemd('disable', 'isp-vpn-web', 'isp-vpn-marzban', 'isp-vpn-renew.timer', check=False)
    if info.get('nginx_enabled'):
        systemd('enable', 'nginx', check=False)
    if info.get('nginx_active'):
        systemd('start', 'nginx', check=False)
    info['status'] = 'recovery' if keep_guard else 'rolled-back'
    save_manifest(info)
    if keep_guard:
        log('Previous data restored. Persistent ISP-only guard and gateway remain enabled.')
        log('NO automatic DIRECT fallback. Repair the proxy, then repeat the installer.')
        log('Explicitly restore the old network policy: sudo isp-vpn rollback --allow-direct')
    else:
        log('Restored the previous data and network policy. Packages remain installed.')
    log('Backup: ' + info['backup'])


def commit():
    info = load(MANIFEST)
    if info.get("status") != "pending":
        raise Failure("There is no pending installation to commit")
    # Require a new SSH connection, not the connection used for installation.
    connection = os.environ.get("SSH_CONNECTION", "")
    if not connection or connection == info.get("install_connection"):
        raise Failure("Open a SECOND SSH session and run: sudo --preserve-env=SSH_CONNECTION isp-vpn commit")
    result = verify(load(RUNTIME))
    info["status"] = "committed"
    info['commit_verification'] = result
    save_manifest(info)
    systemd('stop', 'isp-vpn-rollback.timer', 'isp-vpn-rollback.service', check=False)
    log("Committed. The ISP-only firewall is persistent; the temporary rollback timer is disabled.")


def preflight(args, proxy):
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise Failure("Install on Ubuntu 24.04 using sudo")
    os_release = Path("/etc/os-release").read_text()
    if 'ID=ubuntu' not in os_release or 'VERSION_ID="24.04"' not in os_release:
        raise Failure("This installer supports Ubuntu 24.04 LTS only")
    if not Path("/run/systemd/system").exists():
        raise Failure("A running systemd host is required")
    if is_active('nftables') or is_active('firewalld'):
        raise Failure('An active nftables/firewalld manager needs an explicit migration; UFW is supported automatically')
    if not any(is_active(x) for x in ('systemd-networkd', 'NetworkManager', 'networking')):
        raise Failure('A standard systemd-networkd, NetworkManager or networking service is required for boot fail-closed ordering')
    if MANIFEST.exists() and load(MANIFEST).get("status") in ("pending", "committed"):
        raise Failure("This host is already managed: use isp-vpn status, commit, verify, or rollback")
    if DATA.is_symlink():
        raise Failure("/var/lib/marzban must not be a symlink")
    route = json.loads(text(["ip", "-j", "-4", "route", "get", "1.1.1.1"]))[0]
    server_ip = route.get("prefsrc") or route.get("src")
    if not server_ip or not ipaddress.IPv4Address(server_ip).is_global:
        raise Failure("The server needs a directly assigned public IPv4 address")
    legacy = discover_legacy()
    expected_owner = bool(legacy)
    recovering = MANIFEST.exists() and load(MANIFEST).get('status') == 'recovery'
    gateway_pid = text(['systemctl', 'show', '-p', 'MainPID', '--value', 'isp-vpn-egress'], check=False) if recovering else '0'
    sockets = text(["ss", "-H", "-lntp"]) + "\n" + text(["ss", "-H", "-lnup"])
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        match = re.search(r":(\d+)$", fields[3])
        if not match:
            continue
        port = int(match.group(1))
        if recovering and gateway_pid.isdigit() and int(gateway_pid) > 0 and ('pid=' + gateway_pid + ',') in line:
            continue
        if port in (80, 8443, 10808, 12345, 1053, 1054, 18080, 18081, 18053):
            raise Failure("A required port is already in use: %s" % port)
        if port == 443 and not (expected_owner and '"xray"' in line):
            raise Failure("Port 443 is occupied by an unmanaged service")
        if port == 8000 and not (expected_owner and '"python' in line):
            raise Failure("Port 8000 is occupied by an unmanaged service")
    log("Checking ISP credentials, HTTPS and domain DNS before changing server configuration.")
    gateway_uid = None
    if recovering:
        previous_proxy = load(RUNTIME)['proxy']
        if (previous_proxy['host'], previous_proxy['port']) != (proxy['host'], proxy['port']):
            raise Failure('Recovery requires the same ISP endpoint; an endpoint change needs an explicit network reset first')
        gateway_uid = pwd.getpwnam(USER).pw_uid
    test = probe(proxy, args.domain, server_ip, uid=gateway_uid)
    ssh_ports = (args.ssh_port or []) + [int(x.split()[1]) for x in text(["/usr/sbin/sshd", "-T"]).splitlines()
                                        if x.startswith("port ")]
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if len(connection) == 4:
        ssh_ports.append(int(connection[3]))
    ssh_ports = ssh_ports or [22]
    if any(x in (80, 443) or not 0 < x < 65536 for x in ssh_ports):
        raise Failure("SSH must use a port other than 80 or 443")
    return legacy, server_ip, sorted(set(ssh_ports)), test["exit_ip"]



def install(args):
    args.domain = validate_domain(args.domain)
    for name in (args.admin_user, args.vpn_user):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}", name):
            raise Failure("Usernames must contain 3..32 letters, digits, dots, hyphens or underscores")
    if MANIFEST.exists() and load(MANIFEST).get("status") in ("pending", "committed"):
        existing = load(RUNTIME)
        if existing["domain"] != args.domain or existing["proxy"] != parse_proxy(args.proxy_file):
            raise Failure("An installation already exists with different settings; rollback before rebuilding")
        log(json.dumps(verify(existing), indent=2))
        log("Already installed; no existing users or secrets were replaced.")
        return
    proxy = parse_proxy(args.proxy_file)
    if DATA.is_symlink():
        raise Failure("/var/lib/marzban is a symlink; refusing an ambiguous backup")
    legacy, server_ip, ssh_ports, exit_ip = preflight(args, proxy)
    if legacy:
        db_url = next((x.split("=", 1)[1] for x in legacy[0]["env"]
                       if x.startswith("SQLALCHEMY_DATABASE_URL=")), "")
        if db_url != "sqlite:////var/lib/marzban/db.sqlite3":
            raise Failure("Existing Marzban must use sqlite:////var/lib/marzban/db.sqlite3 for automatic migration")
    if MANIFEST.exists() and load(MANIFEST).get('status') == 'recovery':
        info = load(MANIFEST)
        info['status'] = 'preparing'
    else:
        info = snapshot(legacy)
    info['installer_pid'] = os.getpid()
    info['installer_start'] = Path('/proc/self/stat').read_text().split()[21]
    info["install_connection"] = os.environ.get("SSH_CONNECTION", "")
    save_manifest(info)
    install_control()
    try:
        try:
            identity = pwd.getpwnam(USER)
        except KeyError:
            call(["useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
                  "--shell", "/usr/sbin/nologin", USER])
            identity = pwd.getpwnam(USER)
        uid, gid = identity.pw_uid, identity.pw_gid
        os.chown(CONF, 0, gid)
        os.chmod(CONF, 0o750)
        log("Installing packages through the temporary local ISP proxy.")
        install_packages(proxy, uid, gid)
        if not info['certbot_timer_active'] and not info['certbot_timer_enabled']:
            systemd('disable', '--now', 'certbot.timer', check=False)
        log("Downloading and checking the pinned sing-box and Xray releases.")
        download_sing(proxy, uid)
        core = download_xray(proxy, uid)
        config = {"domain": args.domain, "server_ip": server_ip, "ssh_ports": ssh_ports,
                  "proxy": proxy, "uid": uid, "expected_exit": exit_ip, "dhcp_servers": []}
        for lease in Path("/run/systemd/netif/leases").glob("*"):
            if lease.is_file():
                for line in lease.read_text().splitlines():
                    if line.startswith("SERVER_ADDRESS="):
                        config["dhcp_servers"].append(str(ipaddress.IPv4Address(line.split("=", 1)[1])))
        dump(RUNTIME, config)
        dump(CONF / "sing-box.json", sing_config(proxy), mode=0o640, gid=gid)
        call(["/usr/local/bin/isp-sing-box", "check", "-c", str(CONF / "sing-box.json")])
        install_units()
        install_network_dependencies(info)
        systemd('mask', 'nftables')
        arm_rollback(args.rollback_minutes)
        # The guard is independent of, and starts before, the gateway.
        firewall_apply(check_only=True)
        info['guard_activated'] = True
        save_manifest(info)
        firewall_apply()
        systemd("enable", "isp-vpn-guard")
        systemd("start", "isp-vpn-guard")
        if info["ufw_active"]:
            call(["ufw", "--force", "disable"])
        systemd("restart", "isp-vpn-egress")
        for _ in range(20):
            try:
                if curl_ip() == exit_ip:
                    break
            except Exception:
                pass
            time.sleep(.5)
        else:
            raise Failure("The transparent ISP gateway did not pass the egress test")
        if not info["nginx_active"]:
            systemd("disable", "--now", "nginx", check=False)
        systemd("enable", "docker")
        systemd("start", "docker")
        image = choose_image(info)
        log("Backing up the previous Marzban database and configuration.")
        backup_data(info)
        os.chmod(DATA, 0o700)
        if (DATA / 'db.sqlite3').exists():
            os.chmod(DATA / 'db.sqlite3', 0o600)
        key, short_ids = create_keys()
        server_config = xray_config(args.domain, key, short_ids)
        dump(DATA / "xray_config.json", server_config)
        environment = prepare_environment(info, args.domain)
        write(BASE / "compose.json", compose_config(image, environment, core))
        call(["docker", "compose", "-f", str(BASE / "compose.json"), "config", "--quiet"])
        test_xray(image, core, server_config)
        # Nginx workers must traverse the ACME webroot, but not root-only secrets.
        acme = Path("/var/lib/isp-vpn-acme")
        acme.mkdir(mode=0o755, exist_ok=True)
        write(CONF / "proxy-headers.conf", PROXY_HEADERS, 0o644)
        write(CONF / "nginx.conf", nginx_config(args.domain, tls=False), 0o644)
        systemd("start", "isp-vpn-web")
        log("Obtaining a public HTTPS certificate (the domain must point directly to this VPS).")
        tls_certificate(args.domain, args.email)
        jail = Path("/etc/fail2ban/jail.d/isp-vpn.local")
        if not info["jail_existed"]:
            write(jail, "[sshd]\nenabled = true\nbackend = systemd\nport = " +
                  ",".join(map(str, ssh_ports)) + "\nmaxretry = 6\nfindtime = 86400\nbantime = 3600\n", 0o644)
        systemd("enable", "fail2ban")
        systemd('restart', 'fail2ban')
        systemd('start', 'isp-vpn-marzban')
        user = configure_accounts(args)
        log('Checking HTTPS, subscriptions, VLESS and the kill switch.')
        result = verify(config, user=user, key=key, short_id=short_ids[0], destructive_tests=True)
        for unit in ('isp-vpn-egress', 'isp-vpn-web', 'isp-vpn-marzban', 'isp-vpn-renew.timer'):
            systemd('enable', unit)
        systemd('start', 'isp-vpn-renew.timer')
        info['status'] = 'pending'
        info['verification'] = result
        save_manifest(info)
        log('Installation passed its checks. A temporary rollback timer is still armed.')
        log('OPEN A SECOND SSH SESSION, then run:')
        log('  sudo --preserve-env=SSH_CONNECTION isp-vpn commit')
        log('Show your panel password and subscription locally: sudo isp-vpn credentials')
        log('Panel: https://' + args.domain + '/dashboard/')
        log('Without commit, old data are restored; the ISP-only guard stays enabled.')
        log('Inspect remaining time: systemctl list-timers isp-vpn-rollback.timer')
    except BaseException:
        log('Installation failed or was interrupted; restoring the previous configuration.')
        try:
            rollback(automatic=True)
        except Exception:
            log('Automatic rollback needs attention. Use the datacenter console and: sudo isp-vpn rollback')
        raise


def install_network_dependencies(info):
    for name in info['network_dropins']:
        write(name, '[Unit]\nRequires=isp-vpn-guard.service\nAfter=isp-vpn-guard.service\n', 0o644)
    # Do not restart any network manager during installation.
    systemd('daemon-reload')


def root_required():
    if platform.system() != 'Linux' or os.geteuid() != 0:
        raise Failure('This command must be run as root on the Ubuntu server')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    setup = commands.add_parser('install')
    setup.add_argument('--domain', required=True, help='Panel/subscription hostname with an A record to this VPS')
    setup.add_argument('--proxy-file', required=True)
    setup.add_argument('--email', default='')
    setup.add_argument('--admin-user', default='ispadmin')
    setup.add_argument('--vpn-user', default='personal_isp')
    setup.add_argument('--ssh-port', type=int, action='append')
    setup.add_argument('--rollback-minutes', type=int, default=30)
    preview = commands.add_parser('render')
    preview.add_argument('--output', required=True)
    preview.add_argument('--domain', default='vpn.example.com')
    commands.add_parser('bootstrap-proxy')
    rollback_parser = commands.add_parser('rollback')
    rollback_parser.add_argument('--automatic', action='store_true')
    rollback_parser.add_argument('--allow-direct', action='store_true',
                                 help='Explicitly restore the old network policy, allowing its original egress')
    for name in ('commit', 'status', 'credentials', 'check', 'reload-web'):
        commands.add_parser(name)
    import management
    import monitor
    management.add_commands(commands)
    monitor.add_commands(commands)
    firewall = commands.add_parser('firewall')
    firewall.add_argument('action', choices=['apply'])
    args = parser.parse_args()
    if args.command == 'render':
        domain = validate_domain(args.domain)
        target = Path(args.output)
        target.mkdir(parents=True, exist_ok=True)
        proxy = {'host': '198.51.100.10', 'port': 1080, 'username': 'EXAMPLE', 'password': 'REPLACE_ME'}
        config = {'domain': domain, 'uid': 999, 'proxy': proxy, 'ssh_ports': [22], 'dhcp_servers': []}
        dump(target / 'sing-box.json', sing_config(proxy))
        dump(target / 'xray.json', xray_config(domain, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', ['0123456789abcdef']))
        write(target / 'firewall.nft', firewall_config(config))
        write(target / 'nginx.conf', nginx_config(domain))
        write(target / 'compose.json', compose_config(MARZBAN_IMAGE, {'UVICORN_HOST': '127.0.0.1'}, xray_dir()))
        for name, body in unit_configs().items():
            write(target / name, body)
        log('Rendered offline examples. No system changes or network requests.')
        return
    if args.command == 'bootstrap-proxy':
        bootstrap_proxy()
        return
    root_required()
    if args.command == 'install':
        if not 10 <= args.rollback_minutes <= 60:
            raise Failure('--rollback-minutes must be between 10 and 60')
        # The watchdog uses a separate control lock so a stalled installer cannot block recovery.
        lock_path = '/run/isp-vpn-install.lock'
    elif args.command == 'firewall':
        # Guard activation may be requested by rollback while it holds the control lock.
        lock_path = '/run/isp-vpn-firewall.lock'
    else:
        lock_path = '/run/isp-vpn-control.lock'
    with open(lock_path, 'a') as lock:
        try:
            # Scheduled health checks skip a run instead of waiting for maintenance to finish.
            fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if args.command == 'monitor' else 0))
        except BlockingIOError:
            return
        if args.command == 'install':
            install(args)
        elif args.command == 'firewall':
            firewall_apply()
        elif args.command == 'rollback':
            rollback(automatic=args.automatic, allow_direct=args.allow_direct)
        elif args.command == 'commit':
            commit()
        elif args.command == 'check':
            log(json.dumps(verify(load(RUNTIME)), indent=2))
        elif args.command == 'credentials':
            if load(MANIFEST).get('status') not in ('pending', 'committed'):
                raise Failure('Credentials are available only after a successful installation')
            log(json.dumps(load(ACCESS), ensure_ascii=False, indent=2))
        elif args.command == 'reload-web':
            systemd('reload', 'isp-vpn-web')
        elif args.command == 'status':
            info = load(MANIFEST)
            log('Transaction: ' + info.get('status', 'unknown'))
            log('Domain: ' + load(RUNTIME)['domain'])
            log('Backup: ' + info['backup'])
            for unit in UNITS:
                log(unit + ': ' + ('active' if is_active(unit) else 'inactive'))
            log('Saved installation verification (run isp-vpn check for current results):')
            log(json.dumps(info.get('verification', {}), indent=2))
        elif args.command in monitor.COMMANDS:
            monitor.dispatch(sys.modules[__name__], args)
        else:
            management.dispatch(sys.modules[__name__], args)


if __name__ == '__main__':
    try:
        main()
    except (Failure, OSError, ValueError, urllib.error.URLError, subprocess.TimeoutExpired) as error:
        # Do not print raw response bodies, config files or command arguments.
        log('ERROR: ' + (str(error) if isinstance(error, Failure) else type(error).__name__))
        sys.exit(1)
