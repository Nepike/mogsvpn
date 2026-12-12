"""Operational commands for the installed ISP VPN."""
import getpass
import ipaddress
import json
try:
    import pwd
except ImportError:
    pwd = None
import re
import secrets
import socket
import stat
import struct
import time
import urllib.parse
import urllib.error


def add_commands(commands):
    upgrade_parser = commands.add_parser(
        'upgrade', help='Apply this release to an installed server, keeping users, keys and URLs')
    upgrade_parser.add_argument(
        '--xray', choices=['pinned', 'bundled'], default='pinned',
        help='pinned: the release\'s Xray core (clients need Xray >= 25.5 or a current sing-box); '
             'bundled: the older core shipped in the Marzban image')
    admin = commands.add_parser('admin', help='Change the managed Marzban administrator')
    admin.add_argument('action', choices=['set'])
    admin.add_argument('--username', help='New username, current name by default')
    users = commands.add_parser('user', help='Create users and obtain subscriptions')
    users.add_argument('action', choices=['add', 'show', 'select', 'disable', 'enable', 'revoke'])
    users.add_argument('username')
    users.add_argument('--days', type=int, default=0)
    users.add_argument('--gb', type=int, default=0)


def login(vpn):
    access = vpn.load(vpn.ACCESS)
    for attempt in range(2):
        token = vpn.api('POST', '/api/admin/token', {
            'username': access['admin_user'], 'password': access['admin_password']
        }, form=True)['access_token']
        try:
            vpn.api('GET', '/api/admin', token=token)
            return access, token
        except urllib.error.HTTPError as error:
            if error.code != 401 or attempt:
                raise
            # Marzban records password_reset_at with microseconds, JWT iat uses seconds.
            time.sleep(1.1)


def wait_login(vpn):
    for _ in range(45):
        try:
            return login(vpn)
        except Exception:
            time.sleep(1)
    raise vpn.Failure('Marzban did not become ready within 45 seconds')


def valid_name(vpn, name):
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}', name):
        raise vpn.Failure('Use a username with 3..32 letters, digits, dots, hyphens or underscores')


def admin_set(vpn, args):
    access = vpn.load(vpn.ACCESS)
    username = args.username or access['admin_user']
    valid_name(vpn, username)
    password = getpass.getpass('New administrator password (at least 12 characters): ')
    if len(password) < 12 or password != getpass.getpass('Repeat password: '):
        raise vpn.Failure('Passwords must match and contain at least 12 characters')
    code = """
import json,sys
from app.db import GetDB,crud
from app.models.admin import AdminModify
d=json.load(sys.stdin)
with GetDB() as db:
    admin=crud.get_admin(db,d['old'])
    other=crud.get_admin(db,d['new'])
    if admin is None or (other and other.id != admin.id):
        sys.exit(23)
    admin.username=d['new']
    crud.update_admin(db,admin,AdminModify(password=d['password'],is_sudo=admin.is_sudo))
"""
    result = vpn.call(['docker', 'exec', '-i', vpn.CONTAINER, 'python3', '-c', code],
                      input=json.dumps({'old': access['admin_user'], 'new': username,
                                        'password': password}).encode(), check=False)
    if result.returncode:
        raise vpn.Failure('Administrator change failed. The current name must exist and the new name must be free')
    access.update(admin_user=username, admin_password=password)
    vpn.dump(vpn.ACCESS, access)
    login(vpn)
    vpn.log('Administrator updated. Sign in again with the new credentials.')


def user_command(vpn, args):
    valid_name(vpn, args.username)
    if args.days < 0 or args.gb < 0:
        raise vpn.Failure('--days and --gb must be nonnegative; zero means unlimited')
    if args.action == 'select':
        code = """
import json,sys
from app.db import GetDB,crud
from app.models.user import UserResponse
with GetDB() as db:
    user=crud.get_user(db,json.load(sys.stdin)['username'])
    if user is None: sys.exit(23)
    response=UserResponse.model_validate(user)
    print(json.dumps({'username':response.username,'status':response.status,
                      'subscription_url':response.subscription_url}))
"""
        result = vpn.call(['docker', 'exec', '-i', vpn.CONTAINER, 'python3', '-c', code],
                          input=json.dumps({'username': args.username}).encode(), check=False)
        if result.returncode:
            raise vpn.Failure('The requested VPN user was not found or could not be read')
        user = json.loads(result.stdout)
        config = vpn.load(vpn.RUNTIME) if vpn.RUNTIME.exists() else None
        if config:
            path = urllib.parse.urlsplit(user['subscription_url']).path
            vpn.https_check(config['domain'], path, {200})
        access = vpn.load(vpn.ACCESS)
        access.update(vpn_user=args.username, subscription=user['subscription_url'])
        vpn.dump(vpn.ACCESS, access)
        vpn.log('Selected VPN user for credentials and checks: ' + args.username)
        return
    access, token = login(vpn)
    path = '/api/user/' + urllib.parse.quote(args.username)
    if args.action == 'add':
        # Every VLESS inbound: port 443 and all ISP exits (later exits are added automatically).
        user = vpn.api('POST', '/api/user', {
            'username': args.username, 'status': 'active',
            'expire': int(time.time()) + args.days * 86400 if args.days else 0,
            'data_limit': args.gb * 1024**3,
            'proxies': {'vless': {'flow': 'xtls-rprx-vision'}},
            'inbounds': {'vless': vpn.vless_inbounds(token)}
        }, token=token)
    elif args.action in ('disable', 'enable'):
        user = vpn.api('PUT', path, {'status': 'disabled' if args.action == 'disable' else 'active'}, token=token)
    elif args.action == 'revoke':
        user = vpn.api('POST', path + '/revoke_sub', token=token)
    else:
        user = vpn.api('GET', path, token=token)
    if args.username == access['vpn_user']:
        access['vpn_user'] = args.username
        access['subscription'] = user['subscription_url']
        vpn.dump(vpn.ACCESS, access)
    vpn.log(json.dumps({key: user.get(key) for key in
                       ('username', 'status', 'expire', 'data_limit', 'subscription_url')}, indent=2))


def migrate_exits(vpn, runtime):
    """Older single-proxy installs: the proxy becomes exit "main" with its own VLESS port."""
    busy = vpn.listening_ports()
    for name in vpn.exit_names(runtime):
        item = runtime['exits'][name]
        if 'country' not in item:
            item['country'] = vpn.lookup_country(item['proxy'], int(runtime['uid']))
        if not item.get('label'):
            item['label'] = vpn.default_label(runtime, name, item['country'])
        vpn.assign_ports(runtime, name, busy=busy)
    return runtime


def upgrade(vpn, args=None):
    """Re-render configs from this release, switch Marzban's Xray core, verify, or restore."""
    pinned = getattr(args, 'xray', 'pinned') == 'pinned'
    info = vpn.load(vpn.MANIFEST)
    if info.get('status') != 'committed':
        raise vpn.Failure('Commit the installation before upgrading')
    journal = vpn.STATE / 'proxy-change.json'
    if journal.exists() and vpn.load(journal).get('status') == 'pending':
        raise vpn.Failure('An interrupted ISP change exists. Run isp-vpn proxy undo first')
    access, token = login(vpn)
    files = {'runtime.json': vpn.RUNTIME, 'sing-box.json': vpn.CONF / 'sing-box.json',
             'xray.json': vpn.DATA / 'xray_config.json', 'compose.json': vpn.BASE / 'compose.json',
             'nginx.conf': vpn.CONF / 'nginx.conf'}
    originals = {name: path.read_bytes() for name, path in files.items()}
    modes = {name: stat.S_IMODE(path.stat().st_mode) for name, path in files.items()}
    group = pwd.getpwnam(vpn.USER).pw_gid
    owners = {'sing-box.json': group}
    old_hosts = vpn.api('GET', '/api/hosts', token=token)
    stamp = time.strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(3)
    backup = vpn.STATE / ('before-upgrade-' + stamp)
    backup.mkdir(mode=0o700)
    for name, data in originals.items():
        vpn.write(backup / name, data)
    vpn.dump(backup / 'hosts.json', old_hosts)

    # Prepare and validate everything before the running service is touched.
    runtime = migrate_exits(vpn, vpn.normalize(json.loads(originals['runtime.json'])))
    vpn.adopt_labels(runtime, old_hosts)   # exit names edited in the panel stay
    vpn.capture_profile_visibility(runtime, old_hosts, runtime['default'])
    default = vpn.default_exit(runtime)
    core = None
    if pinned:
        vpn.log('Downloading and checking the pinned Xray core %s.' % vpn.XRAY_VERSION)
        core = vpn.download_xray(default['proxy'], runtime['uid'])
    else:
        vpn.log('Using the Xray core bundled in the Marzban image.')
    config = json.loads(originals['xray.json'])
    reality = vpn.base_inbound(config)['streamSettings']['realitySettings']
    reality['serverNames'] = [runtime['domain'], vpn.REALITY_SNI]
    config = vpn.apply_exits(config, runtime)
    compose = vpn.use_xray(json.loads(originals['compose.json']), core)
    vpn.test_xray(compose['services']['marzban']['image'], core, config)
    gateway = vpn.gateway_config(runtime)
    candidate = vpn.CONF / 'sing-box-next.json'
    vpn.dump(candidate, gateway, mode=0o640, gid=group)
    try:
        vpn.call(['/usr/local/bin/isp-sing-box', 'check', '-c', str(candidate)])
    finally:
        candidate.unlink(missing_ok=True)
    vpn.firewall_apply(check_only=True, config=runtime)
    try:
        vpn.save_runtime(runtime, mode=modes['runtime.json'])
        vpn.dump(files['sing-box.json'], gateway, mode=0o640, gid=group)
        vpn.dump(files['xray.json'], config, mode=modes['xray.json'])
        vpn.write(files['compose.json'], json.dumps(compose, indent=2), modes['compose.json'])
        vpn.call(['docker', 'compose', '-f', str(files['compose.json']), 'config', '--quiet'])
        vpn.write(files['nginx.conf'], vpn.nginx_config(runtime['domain']), modes['nginx.conf'])
        vpn.call(['nginx', '-t', '-c', str(files['nginx.conf'])])
        vpn.install_units()
        vpn.firewall_apply()
        vpn.log('Restarting the gateway, web frontend and Marzban; VPN sessions reconnect in a few seconds.')
        vpn.systemd('restart', 'isp-vpn-egress')
        vpn.systemd('restart', 'isp-vpn-web')
        vpn.systemd('restart', 'isp-vpn-marzban')
        access, token = wait_login(vpn)
        vpn.sync_hosts(token, runtime, current=old_hosts)
        user = vpn.ensure_user_exits(token, access['vpn_user'], runtime)
        # A dead non-default exit does not block the upgrade (fail-closed); a wrong IP always does.
        vpn.verify(runtime, user=user, key=reality['privateKey'], short_id=reality['shortIds'][0],
                   required={runtime['default']})
    except BaseException:
        vpn.log('Upgrade failed; restoring the previous configuration.')
        for name, path in files.items():
            vpn.write(path, originals[name], modes[name], gid=owners.get(name))
        vpn.firewall_apply()
        vpn.systemd('restart', 'isp-vpn-egress', check=False)
        vpn.systemd('restart', 'isp-vpn-web', check=False)
        vpn.systemd('restart', 'isp-vpn-marzban')
        access, token = wait_login(vpn)
        vpn.restore_hosts(token, old_hosts)
        raise
    # Publish the same validated source as the persistent CLI.
    vpn.install_control()
    if pinned:
        vpn.remove_old_xray()
    vpn.log('Upgraded: %s Xray core, one Microsoft SNI profile, nginx logs in journald.'
            % (vpn.XRAY_VERSION if pinned else 'bundled'))
    for name in vpn.exit_names(runtime):
        item = runtime['exits'][name]
        vpn.log('ISP exit "%s": profile "%s" on VLESS port %s, exit IP %s%s.' % (
            name, vpn.exit_label(runtime, name), item['port'], item['expected_exit'],
            ' (also port 443)' if name == runtime['default'] else ''))
    vpn.log('Saved previous configuration: ' + str(backup))


def remove_tagged_rule(vpn, tag):
    rules = vpn.text(['nft', '-a', 'list', 'chain', 'inet', 'isp_vpn_guard', 'output'])
    for line in rules.splitlines():
        if tag in line:
            handle = re.search(r'# handle (\d+)', line)
            if handle:
                vpn.call(['nft', 'delete', 'rule', 'inet', 'isp_vpn_guard', 'output',
                          'handle', handle.group(1)], check=False)


# --- UDP diagnostics -------------------------------------------------------------

STUN_SERVERS = (('stun.l.google.com', 19302), ('stun.cloudflare.com', 3478))
STUN_COOKIE = 0x2112A442


def socks_udp_header(host, port):
    try:
        address = b'\x01' + socket.inet_aton(host)
    except OSError:
        name = host.encode('idna')
        address = b'\x03' + bytes([len(name)]) + name
    return b'\x00\x00\x00' + address + struct.pack('!H', port)


def socks_udp_payload(data):
    """Strip the SOCKS5 UDP reply header; None for fragmented or malformed datagrams."""
    if len(data) < 10 or data[2] != 0:
        return None
    size = {1: 4, 4: 16}.get(data[3])
    if data[3] == 3:
        size = 1 + data[4]
    if size is None or len(data) < 4 + size + 2:
        return None
    return data[4 + size + 2:]


def udp_exchange(sock, relay, packet, accept, tries=3):
    for _ in range(tries):
        started = time.monotonic()
        sock.sendto(packet, relay)
        deadline = started + 3
        while time.monotonic() < deadline:
            sock.settimeout(max(.05, deadline - time.monotonic()))
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                break
            payload = socks_udp_payload(data)
            if payload is not None and accept(payload):
                return payload, int((time.monotonic() - started) * 1000)
    return None, None


def stun_mapped_address(reply, transaction):
    if len(reply) < 20 or reply[8:20] != transaction or struct.unpack('!H', reply[:2])[0] != 0x0101:
        return None
    offset, plain = 20, None
    while offset + 4 <= len(reply):
        kind, length = struct.unpack('!HH', reply[offset:offset + 4])
        value = reply[offset + 4:offset + 4 + length]
        if kind in (0x0020, 0x0001) and len(value) >= 8 and value[1] == 1:
            address = value[4:8]
            if kind == 0x0020:
                address = bytes(a ^ b for a, b in zip(address, struct.pack('!I', STUN_COOKIE)))
                return socket.inet_ntoa(address)
            plain = socket.inet_ntoa(address)
        offset += 4 + length + (-length % 4)
    return plain


def stun_via(datagram, relay, servers=STUN_SERVERS):
    """First STUN server answering through a SOCKS5 UDP relay: ((host, port), public address, ms)."""
    for host, port in servers:
        transaction = secrets.token_bytes(12)
        request = struct.pack('!HHI', 1, 0, STUN_COOKIE) + transaction
        try:
            target = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
        except OSError:
            target = host
        reply, ms = udp_exchange(datagram, relay, socks_udp_header(target, port) + request,
                                 lambda data, transaction=transaction: data[8:20] == transaction)
        mapped = reply and stun_mapped_address(reply, transaction)
        if mapped:
            return (host, port), mapped, ms
    return None, None, None


def socks_udp_associate(vpn, control):
    """UDP ASSOCIATE from any local address; the TCP session keeps the association alive."""
    control.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    reply = vpn.recv_exact(control, 4)
    if reply[0] != 5 or reply[1] != 0:
        raise vpn.Failure('UDP ASSOCIATE was rejected (SOCKS5 reply code %s)' % reply[1])
    if reply[3] != 1:
        raise vpn.Failure('a non-IPv4 UDP relay was offered (address type %s)' % reply[3])
    ip = socket.inet_ntoa(vpn.recv_exact(control, 4))
    return ip, struct.unpack('!H', vpn.recv_exact(control, 2))[0]


def udp_probe(vpn, proxy, uid, expected=None):
    """Check an ISP proxy's UDP relay as the gateway UID with DNS and STUN.

    Only a temporary firewall rule for that relay is added, and it is always removed."""
    tag = 'isp-vpn-udp-test-' + secrets.token_hex(6)
    control = vpn.open_socket(uid)
    datagram = None
    rule_added = False
    try:
        control.settimeout(15)
        control.connect((proxy['host'], proxy['port']))
        vpn.socks_auth(control, proxy)
        try:
            relay_ip, relay_port = socks_udp_associate(vpn, control)
        except vpn.Failure as error:
            raise vpn.Failure('UDP is NOT supported by the ISP proxy: %s' % error) from None
        if relay_ip == '0.0.0.0':
            relay_ip = proxy['host']
        ipaddress.IPv4Address(relay_ip)
        where = 'the proxy host' if relay_ip == proxy['host'] else 'a DIFFERENT host ' + relay_ip
        vpn.log('UDP ASSOCIATE accepted: relay on %s, UDP port %s.' % (where, relay_port))
        rule = (f'insert rule inet isp_vpn_guard output meta skuid {uid} ip daddr {relay_ip} '
                f'udp dport {relay_port} accept comment "{tag}"\n')
        vpn.call(['nft', '-f', '-'], input=rule.encode())
        rule_added = True
        datagram = vpn.open_socket(uid, socket.SOCK_DGRAM)
        relay = (relay_ip, relay_port)

        query_id = secrets.token_bytes(2)
        query = query_id + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
        answer, dns_ms = udp_exchange(datagram, relay, socks_udp_header('1.1.1.1', 53) + query,
                                      lambda data: data[:2] == query_id and len(data) >= 12)
        dns_ok = answer is not None and struct.unpack('!H', answer[6:8])[0] > 0
        vpn.log('DNS over UDP (1.1.1.1:53): ' + ('OK, %s ms' % dns_ms if dns_ok else 'no reply'))
        server, mapped, stun_ms = stun_via(datagram, relay)
        if mapped:
            same = '' if not expected else (' (same as the TCP exit)' if mapped == expected
                                            else ' (TCP exit is %s)' % expected)
            vpn.log('STUN %s:%s: OK, %s ms, public UDP address %s%s' % (server[0], server[1], stun_ms, mapped, same))
        else:
            vpn.log('STUN: no reply')
        if not dns_ok and not mapped:
            raise vpn.Failure('UDP ASSOCIATE was accepted, but no UDP replies came back: UDP does not work')
        return {'relay': relay_ip, 'udp_exit': mapped}
    finally:
        if datagram:
            datagram.close()
        control.close()
        if rule_added:
            remove_tagged_rule(vpn, tag)


def local_udp_check(vpn, port=10808, servers=STUN_SERVERS):
    """STUN through a local SOCKS5 inbound: by default the gateway path Xray uses for client UDP."""
    control = socket.create_connection(('127.0.0.1', port), timeout=10)
    datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        control.sendall(b'\x05\x01\x00')
        if vpn.recv_exact(control, 2) != b'\x05\x00':
            raise vpn.Failure('The local SOCKS5 inbound refused the handshake')
        relay_ip, relay_port = socks_udp_associate(vpn, control)
        if relay_ip == '0.0.0.0':
            relay_ip = '127.0.0.1'
        _, mapped, _ = stun_via(datagram, (relay_ip, relay_port), servers)
        if not mapped:
            raise vpn.Failure('UDP through the ISP gets no replies (STUN)')
        return mapped
    finally:
        datagram.close()
        control.close()


def dispatch(vpn, args):
    if args.command == 'upgrade':
        upgrade(vpn, args)
    elif args.command == 'admin':
        admin_set(vpn, args)
    elif args.command == 'user':
        user_command(vpn, args)
