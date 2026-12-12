"""ISP exits: several SOCKS5 proxies side by side, each with its own VLESS port.

Every change (add, set, remove, default, UDP) goes through one transaction: render sing-box,
Xray, firewall and Marzban hosts from the new runtime, validate them, apply, verify each exit's
IP end to end and restore everything on any failure. `proxy undo` returns to the previous state.
"""
import contextlib
import copy
import json
try:
    import pwd
except ImportError:
    pwd = None
import secrets
import stat

import management

COMMANDS = ('proxy', 'udp', 'udp-test')
JOURNAL = 'proxy-change.json'


def add_commands(commands):
    proxy = commands.add_parser(
        'proxy', help='ISP exits: list, add, set, rename, remove, default, test, undo',
        description='Each ISP proxy is an exit with its own VLESS port and profile in the subscription; '
                    'port 443 uses the default exit.')
    proxy.add_argument('action', choices=['list', 'add', 'set', 'rename', 'remove', 'default', 'test', 'undo'])
    proxy.add_argument('name', nargs='?', help='exit name: lowercase letters and digits, e.g. de or us2')
    proxy.add_argument('new_name', nargs='?', help='rename only: the new exit name')
    proxy.add_argument('--file', help='file with one line LOGIN:PASSWORD@PUBLIC_IPV4:PORT')
    proxy.add_argument('--label', help='profile name in VPN clients (default: flag and country code)')
    proxy.add_argument('--port', type=int, help='public VLESS port of a new exit (default: first free of '
                                                '2053, 2083, 2087, 2096, 2443, ...)')
    udp = commands.add_parser('udp', help='UDP for VPN clients through the ISP proxies')
    udp.add_argument('action', choices=['test', 'status', 'enable', 'disable'],
                     help='test: check a proxy without changes; enable/disable: switch with verification')
    udp.add_argument('name', nargs='?', help='exit for udp test (default: the default exit)')
    udp.add_argument('--allow-quic', action='store_true',
                     help='also relay QUIC (UDP/443); blocked by default so browsers use steadier TCP')
    commands.add_parser('udp-test', help='same as: udp test')


# --- Probing a proxy -------------------------------------------------------------

@contextlib.contextmanager
def gateway_access(vpn, uid, proxy):
    """Temporarily let the gateway UID reach one more ISP endpoint (for probes before a change)."""
    tag = 'isp-vpn-probe-' + secrets.token_hex(8)
    rule = (f'insert rule inet isp_vpn_guard output meta skuid {int(uid)} '
            f'ip daddr {proxy["host"]} tcp dport {int(proxy["port"])} accept comment "{tag}"\n')
    vpn.call(['nft', '-f', '-'], input=rule.encode())
    try:
        yield
    finally:
        # After a full ruleset replacement the temporary rule no longer exists.
        management.remove_tagged_rule(vpn, tag)


def probe_proxy(vpn, config, proxy):
    """Exit IP, country and UDP support of a proxy, checked as the gateway UID."""
    uid = int(config['uid'])
    with gateway_access(vpn, uid, proxy):
        exit_ip = vpn.probe(proxy, uid=uid)['exit_ip']
        country = vpn.lookup_country(proxy, uid)
        vpn.log('TCP: OK, exit IP %s%s.' % (exit_ip, ', country ' + country if country else ''))
        try:
            udp = management.udp_probe(vpn, proxy, uid, expected=exit_ip)
            relays = sorted({udp['relay'], proxy['host']})
        except (vpn.Failure, OSError) as error:
            vpn.log('UDP: not available (%s). This exit gets TCP and DNS only; calls and games '
                    'may not work through it.' % (error if isinstance(error, vpn.Failure) else type(error).__name__))
            relays = None
    return {'exit_ip': exit_ip, 'country': country, 'udp_relays': relays}


def set_proxy(item, proxy, found):
    item.update(proxy=proxy, expected_exit=found['exit_ip'], country=found['country'])
    item.pop('udp_relays', None)
    if found['udp_relays']:
        item['udp_relays'] = found['udp_relays']


def refuse_duplicate(vpn, config, proxy, name=None):
    for other, item in config['exits'].items():
        if other != name and item['proxy'] == proxy:
            raise vpn.Failure('These credentials already belong to exit "%s"' % other)


def exit_by_name(vpn, config, name):
    if not name:
        raise vpn.Failure('Name the exit. Exits: %s' % ', '.join(sorted(config['exits'])))
    if name not in config['exits']:
        raise vpn.Failure('No exit "%s". Exits: %s' % (name, ', '.join(sorted(config['exits']))))
    return config['exits'][name]


# --- The transaction -------------------------------------------------------------

def gateway_group(vpn):
    return pwd.getpwnam(vpn.USER).pw_gid


def check_gateway(vpn, gateway, group):
    candidate = vpn.CONF / 'sing-box-next.json'
    vpn.dump(candidate, gateway, mode=0o640, gid=group)
    try:
        vpn.call(['/usr/local/bin/isp-sing-box', 'check', '-c', str(candidate)])
    finally:
        candidate.unlink(missing_ok=True)


def selected_user(vpn, token, access, runtime):
    return vpn.ensure_user_exits(token, access['vpn_user'], runtime)


def apply_change(vpn, new, required=frozenset(), journal=True, renamed=None, keep_labels=()):
    """Apply a new runtime to every component, verify end to end, or restore the previous state.

    `required`: exits that must answer after the change. The others may be down (fail-closed), but
    every exit that answers must show its own verified IP, through its gateway port and over VLESS.
    `renamed`: {new exit name: old name}; `keep_labels`: exits whose label this command sets."""
    if vpn.load(vpn.MANIFEST).get('status') != 'committed':
        raise vpn.Failure('Commit the installation first')
    journal_path = vpn.STATE / JOURNAL
    if journal and journal_path.exists() and vpn.load(journal_path).get('status') == 'pending':
        raise vpn.Failure('An interrupted change exists. Run isp-vpn proxy undo first')
    new = vpn.normalize(new)
    files = {'runtime': vpn.RUNTIME, 'gateway': vpn.CONF / 'sing-box.json', 'xray': vpn.DATA / 'xray_config.json'}
    originals = {name: path.read_bytes() for name, path in files.items()}
    modes = {name: stat.S_IMODE(path.stat().st_mode) for name, path in files.items()}
    group = gateway_group(vpn)

    # Render and validate everything before the running services are touched.
    old_xray = json.loads(originals['xray'])
    xray = vpn.apply_exits(copy.deepcopy(old_xray), new)
    gateway = vpn.gateway_config(new)
    gateway_changed = gateway != json.loads(originals['gateway'])
    # A new default exit also restarts Xray: it flushes DNS answers cached for the old country.
    xray_changed = xray != old_xray or new['default'] != vpn.normalize(json.loads(originals['runtime']))['default']
    if gateway_changed:
        check_gateway(vpn, gateway, group)
    if xray_changed:
        compose = vpn.load(vpn.BASE / 'compose.json')
        vpn.test_xray(compose['services']['marzban']['image'], vpn.compose_xray_dir(compose), xray)
    vpn.firewall_apply(check_only=True, config=new)
    reality = vpn.base_inbound(xray)['streamSettings']['realitySettings']
    access, token = management.login(vpn)
    old_hosts = vpn.api('GET', '/api/hosts', token=token)
    # Panel edits survive: exit names renamed there become labels; other host options are kept.
    old_names = set(vpn.normalize(json.loads(originals['runtime']))['exits'])
    renamed = renamed or {}
    tags = {'exit-' + new_name: 'exit-' + old_name for new_name, old_name in renamed.items()}
    fresh = {'exit-' + name for name in new['exits'] if name not in old_names and name not in renamed}
    vpn.adopt_labels(new, old_hosts, tags, keep=set(keep_labels) | {x[5:] for x in fresh})
    previous = vpn.normalize(json.loads(originals['runtime']))
    vpn.capture_profile_visibility(previous, old_hosts, previous['default'])
    vpn.capture_profile_visibility(new, old_hosts, previous['default'], renamed, fresh)
    record = {'status': 'pending', 'old_runtime': previous, 'old_hosts': old_hosts}
    if journal:
        vpn.dump(journal_path, record)
    try:
        vpn.save_runtime(new, mode=modes['runtime'])
        vpn.dump(files['gateway'], gateway, mode=0o640, gid=group)
        vpn.firewall_apply()
        vpn.dump(files['xray'], xray, mode=modes['xray'])
        if gateway_changed or xray_changed:
            vpn.log('Applying: %s. VPN sessions reconnect in a few seconds.' % ', '.join(
                x for x, changed in (('gateway', gateway_changed), ('Marzban/Xray', xray_changed)) if changed))
        if gateway_changed:
            vpn.systemd('restart', 'isp-vpn-egress')
        if xray_changed:
            vpn.systemd('restart', 'isp-vpn-marzban')
            access, token = management.wait_login(vpn)
        vpn.sync_hosts(token, new, current=old_hosts, renamed=tags, fresh=fresh)
        user = selected_user(vpn, token, access, new)
        vpn.log('Checking every exit: gateway, VLESS end to end, DNS%s.'
                % (' and UDP' if new['client_udp'].get('enabled') else ''))
        result = vpn.verify(new, user=user, key=reality['privateKey'], short_id=reality['shortIds'][0],
                            required=set(required))
    except BaseException:
        vpn.log('The change failed; restoring the previous configuration.')
        for name, path in files.items():
            vpn.write(path, originals[name], modes[name], gid=group if name == 'gateway' else None)
        vpn.firewall_apply()
        if gateway_changed:
            vpn.systemd('restart', 'isp-vpn-egress')
        if xray_changed:
            vpn.systemd('restart', 'isp-vpn-marzban')
        _, token = management.wait_login(vpn)
        vpn.restore_hosts(token, old_hosts)
        vpn.verify(previous, required={previous['default']})
        if journal:
            record['status'] = 'failed-restored'
            vpn.dump(journal_path, record)
        raise
    if journal:
        record['status'] = 'committed'
        vpn.dump(journal_path, record)
    return result


def restore_runtime(vpn, old, old_hosts=None):
    """Restore exit settings while preserving independent runtime changes."""
    snapshot = vpn.normalize(old)
    old = vpn.load_runtime()
    for key in ('exits', 'default', 'client_udp', 'retired_ports'):
        old[key] = snapshot[key]
    if 'next_socks' in snapshot:
        old['next_socks'] = snapshot['next_socks']
    else:
        old.pop('next_socks', None)
    group = gateway_group(vpn)
    path = vpn.DATA / 'xray_config.json'
    mode = stat.S_IMODE(path.stat().st_mode)
    xray = vpn.apply_exits(vpn.load(path), old)
    try:
        _, token = management.login(vpn)
        hosts = vpn.api('GET', '/api/hosts', token=token)
        if old_hosts is None:
            vpn.adopt_labels(old, hosts)
    except Exception:
        hosts = None   # Marzban may be down after an interrupted change: restore anyway.
    vpn.save_runtime(old)
    vpn.dump(vpn.CONF / 'sing-box.json', vpn.gateway_config(old), mode=0o640, gid=group)
    vpn.firewall_apply()
    vpn.dump(path, xray, mode=mode)
    vpn.systemd('restart', 'isp-vpn-egress')
    vpn.systemd('restart', 'isp-vpn-marzban')
    _, token = management.wait_login(vpn)
    if old_hosts is None:
        vpn.sync_hosts(token, old, current=hosts)
    else:
        vpn.restore_hosts(token, old_hosts)
    vpn.verify(old, required={old["default"]})


# --- proxy commands --------------------------------------------------------------

def udp_state(vpn, config, name):
    if not config['exits'][name].get('udp_relays'):
        return 'no (proxy)'
    return 'on' if vpn.exit_udp(config, name) else 'off'


def proxy_list(vpn):
    config = vpn.load_runtime()
    rows = [('', 'EXIT', 'PROFILE', 'PORT', 'ISP PROXY', 'EXIT IP', 'UDP')]
    for name in vpn.exit_names(config):
        item = config['exits'][name]
        rows.append(('*' if name == config['default'] else '', name, vpn.exit_label(config, name),
                     str(item.get('port') or '-'), '%s:%s' % (item['proxy']['host'], item['proxy']['port']),
                     item.get('expected_exit') or '?', udp_state(vpn, config, name)))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        vpn.log('  '.join(value.ljust(width) for value, width in zip(row, widths)).rstrip())
    client = config['client_udp']
    vpn.log('* default exit: port 443 (Main), server traffic and DNS go through "%s".'
            % config['default'])
    vpn.log('Client UDP: %s%s.' % ('enabled' if client.get('enabled') else 'disabled (isp-vpn udp enable)',
                                   ', QUIC ' + ('allowed' if client.get('quic') else 'blocked')
                                   if client.get('enabled') else ''))


def summary(vpn, config, name):
    item = config['exits'][name]
    vpn.log('Exit "%s": profile "%s", VLESS port %s, exit IP %s, UDP %s.' % (
        name, vpn.exit_label(config, name), item['port'], item['expected_exit'], udp_state(vpn, config, name)))


def proxy_add(vpn, args):
    name = vpn.validate_exit_name(args.name)
    config = vpn.load_runtime()
    if name in config['exits']:
        raise vpn.Failure('Exit "%s" exists. Change it with: isp-vpn proxy set %s --file FILE' % (name, name))
    if not args.file:
        raise vpn.Failure('Use: isp-vpn proxy add %s --file /root/%s.txt' % (name, name))
    label = vpn.validate_label(args.label) if args.label else None
    proxy = vpn.parse_proxy(args.file)
    refuse_duplicate(vpn, config, proxy)
    vpn.log('Checking the new ISP proxy (only the gateway may reach it; nothing is changed yet).')
    found = probe_proxy(vpn, config, proxy)
    same = [other for other, item in config['exits'].items() if item.get('expected_exit') == found['exit_ip']]
    if same:
        vpn.log('NOTE: exit "%s" already uses the same exit IP.' % same[0])
    new = copy.deepcopy(config)
    new['exits'][name] = item = {}
    set_proxy(item, proxy, found)
    item['label'] = label or vpn.default_label(new, name, found['country'])
    vpn.assign_ports(new, name, args.port, busy=vpn.listening_ports())
    apply_change(vpn, new, required={name})
    summary(vpn, new, name)
    vpn.log('Refresh the subscription in your VPN client: the new profile is "%s".' % item['label'])
    vpn.log('If the datacenter has its own firewall, allow TCP %s there.' % item['port'])


def proxy_set(vpn, args):
    config = vpn.load_runtime()
    name = args.name or config['default']
    exit_by_name(vpn, config, name)
    if not args.file and not args.label:
        raise vpn.Failure('Use --file FILE (new credentials) and/or --label TEXT (profile name)')
    if args.port is not None:
        raise vpn.Failure('The port of an existing exit stays fixed: client profiles depend on it')
    new = copy.deepcopy(config)
    item = new['exits'][name]
    required = set()
    if args.file:
        proxy = vpn.parse_proxy(args.file)
        refuse_duplicate(vpn, config, proxy, name)
        vpn.log('Checking the new ISP proxy for exit "%s" (nothing is changed yet).' % name)
        found = probe_proxy(vpn, config, proxy)
        if found['exit_ip'] != item.get('expected_exit'):
            vpn.log('NOTE: the exit IP of "%s" changes from %s to %s.' % (name, item.get('expected_exit'),
                                                                          found['exit_ip']))
        set_proxy(item, proxy, found)
        required = {name}
    if args.label:
        item['label'] = vpn.validate_label(args.label)
    apply_change(vpn, new, required=required, keep_labels={name} if args.label else ())
    summary(vpn, new, name)
    if args.label:
        vpn.log('Refresh the subscription in your VPN client to see the new profile name.')


def proxy_rename(vpn, args):
    """Rename an exit: same proxy, VLESS port, gateway port and profile name; new inbound tag."""
    config = vpn.load_runtime()
    exit_by_name(vpn, config, args.name)
    new_name = vpn.validate_exit_name(args.new_name)
    if new_name in config['exits']:
        raise vpn.Failure('Exit "%s" already exists' % new_name)
    new = copy.deepcopy(config)
    new['exits'][new_name] = new['exits'].pop(args.name)
    if new['default'] == args.name:
        new['default'] = new_name
    apply_change(vpn, new, renamed={new_name: args.name})
    vpn.log('Exit "%s" is now "%s"; port %s, proxy and profile are unchanged. In the panel the inbound is '
            '"exit-%s". Refresh the subscription in your VPN client.' % (
                args.name, new_name, new['exits'][new_name]['port'], new_name))


def proxy_remove(vpn, args):
    config = vpn.load_runtime()
    item = exit_by_name(vpn, config, args.name)
    if args.name == config['default']:
        others = [x for x in config['exits'] if x != args.name]
        raise vpn.Failure('"%s" is the default exit. First: isp-vpn proxy default %s'
                          % (args.name, others[0] if others else 'OTHER'))
    new = copy.deepcopy(config)
    del new['exits'][args.name]
    # The port stays reserved for this name: stale client profiles never reach another country.
    new['retired_ports'][str(item['port'])] = args.name
    apply_change(vpn, new)
    vpn.log('Exit "%s" removed; its profile disappears after a subscription refresh. Port %s stays '
            'reserved for "%s" (proxy add %s reuses it).' % (args.name, item['port'], args.name, args.name))


def proxy_default(vpn, args):
    config = vpn.load_runtime()
    exit_by_name(vpn, config, args.name)
    if args.name == config['default']:
        vpn.log('"%s" is already the default exit.' % args.name)
        return
    new = copy.deepcopy(config)
    new['default'] = args.name
    apply_change(vpn, new, required={args.name})
    vpn.log('Default exit: "%s" (%s). Refresh the subscription for Main on port 443 and the '
            'other pinned profiles.' % (args.name, new['exits'][args.name]['expected_exit']))


def proxy_test(vpn, args):
    config = vpn.load_runtime()
    if args.file:
        vpn.log('Checking a proxy without adding it (nothing is changed).')
        probe_proxy(vpn, config, vpn.parse_proxy(args.file))
        return
    names = [args.name] if args.name else vpn.exit_names(config)
    failed = []
    for name in names:
        item = exit_by_name(vpn, config, name)
        url = 'socks5h://127.0.0.1:%s' % item['socks']
        try:
            seen = vpn.curl_ip(url)
        except vpn.Failure:
            vpn.log('%-12s FAIL: no answer through %s:%s' % (name, item['proxy']['host'], item['proxy']['port']))
            failed.append(name)
            continue
        line = '%-12s %s %s' % (name, 'OK  ' if seen == item['expected_exit'] else 'FAIL', seen)
        if seen != item['expected_exit']:
            line += ' (verified: %s; the ISP changed it? isp-vpn proxy set %s --file ...)' % (
                item['expected_exit'], name)
            failed.append(name)
        if vpn.exit_udp(config, name):
            try:
                line += ', UDP %s' % management.local_udp_check(vpn, port=item['socks'])
            except (vpn.Failure, OSError):
                line += ', UDP FAIL'
                failed.append(name)
        vpn.log(line)
    if failed:
        raise vpn.Failure('Exits with problems: %s' % ', '.join(sorted(set(failed))))


def proxy_undo(vpn):
    journal_path = vpn.STATE / JOURNAL
    if not journal_path.exists():
        raise vpn.Failure('There is no change to undo')
    record = vpn.load(journal_path)
    if record.get('status') not in ('pending', 'committed'):
        raise vpn.Failure('Nothing to undo: the last change is "%s"' % record.get('status'))
    restore_runtime(vpn, record['old_runtime'], record.get('old_hosts'))
    record['status'] = 'undone'
    vpn.dump(journal_path, record)
    vpn.log('Restored the ISP exits before the last change. Check: isp-vpn check')


# --- UDP commands ----------------------------------------------------------------

def udp_test(vpn, config, name):
    item = exit_by_name(vpn, config, name)
    management.udp_probe(vpn, item['proxy'], int(config['uid']), expected=item.get('expected_exit'))
    vpn.log('RESULT: the proxy of exit "%s" relays UDP. Nothing was changed; its client UDP is %s.'
            % (name, udp_state(vpn, config, name)))


def udp_set(vpn, enabled, quic=False):
    config = vpn.load_runtime()
    new = copy.deepcopy(config)
    new['client_udp'] = {'enabled': bool(enabled), 'quic': bool(quic) if enabled else False}
    required = set()
    if enabled:
        for name in vpn.exit_names(config):
            item = new['exits'][name]
            vpn.log('Exit "%s":' % name)
            try:
                probe = management.udp_probe(vpn, item['proxy'], int(config['uid']),
                                             expected=item.get('expected_exit'))
                item['udp_relays'] = sorted({probe['relay'], item['proxy']['host']})
                required.add(name)
            except (vpn.Failure, OSError) as error:
                vpn.log('  UDP unavailable (%s): clients of this exit keep TCP and DNS.'
                        % (error if isinstance(error, vpn.Failure) else type(error).__name__))
                item.pop('udp_relays', None)
        if not required:
            raise vpn.Failure('None of the ISP proxies relays UDP; nothing was changed')
    apply_change(vpn, new, required=required)
    if enabled:
        vpn.log('UDP is enabled for clients of: %s; QUIC (UDP/443) is %s.' % (
            ', '.join(sorted(required)), 'allowed' if quic else 'blocked, browsers use TCP'))
    else:
        vpn.log('UDP is disabled: VPN clients have TCP and DNS only.')


def udp_command(vpn, args):
    action = 'test' if args.command == 'udp-test' else args.action
    config = vpn.load_runtime()
    if action == 'test':
        udp_test(vpn, config, getattr(args, 'name', None) or config['default'])
    elif action == 'status':
        client = config['client_udp']
        if not client.get('enabled'):
            vpn.log('UDP for VPN clients: disabled (DNS only). Enable: sudo isp-vpn udp enable')
            return
        vpn.log('UDP for VPN clients: enabled; QUIC (UDP/443): %s.' % ('allowed' if client.get('quic') else 'blocked'))
        for name in vpn.exit_names(config):
            relays = vpn.exit_udp(config, name)
            if not relays:
                vpn.log('  %-12s no UDP (the proxy does not relay it)' % name)
                continue
            port = vpn.DEFAULT_SOCKS if name == config['default'] else config['exits'][name]['socks']
            try:
                address = management.local_udp_check(vpn, port=port)
            except (vpn.Failure, OSError) as error:
                address = 'FAIL (%s)' % (error if isinstance(error, vpn.Failure) else type(error).__name__)
            vpn.log('  %-12s relay %s; public UDP address %s' % (name, ', '.join(relays), address))
    else:
        udp_set(vpn, action == 'enable', args.allow_quic)


def dispatch(vpn, args):
    if args.command in ('udp', 'udp-test'):
        udp_command(vpn, args)
    elif args.action == 'list':
        proxy_list(vpn)
    elif args.action == 'add':
        proxy_add(vpn, args)
    elif args.action == 'set':
        proxy_set(vpn, args)
    elif args.action == 'rename':
        proxy_rename(vpn, args)
    elif args.action == 'remove':
        proxy_remove(vpn, args)
    elif args.action == 'default':
        proxy_default(vpn, args)
    elif args.action == 'test':
        proxy_test(vpn, args)
    else:
        proxy_undo(vpn)
