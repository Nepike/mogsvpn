"""Health checks with Telegram alerts for the installed ISP VPN.

Alerts use a dedicated system user whose only direct egress is HTTPS to the Telegram Bot
API networks (see TELEGRAM_NETS in isp_vpn.py). Everything else still goes through the ISP,
so an alert can be delivered exactly when the ISP proxy is down. No DNS is needed at alert
time: Bot API addresses are resolved during setup and a known address is kept as fallback.
"""
import concurrent.futures
import getpass
import http.client
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import time
import urllib.parse
try:
    import pwd
except ImportError:
    pwd = None

COMMANDS = ('monitor', 'notify')
API_HOST = 'api.telegram.org'
FALLBACK_IPS = ('149.154.167.220',)
FAILS_BEFORE_ALERT = 2      # two consecutive runs, about 4 minutes with the default timer
REMIND_AFTER = 6 * 3600
CERT_WARN_DAYS = 14
DISK_WARN_PERCENT = 90
CERT = Path('/etc/letsencrypt/live/isp-vpn/fullchain.pem')
EXTRA_UNITS = ('isp-vpn-renew.timer', 'docker', 'fail2ban')
LABELS = {'firewall': 'Firewall (запрет прямого выхода)', 'egress': 'Выход через ISP',
          'https': 'Панель по HTTPS', 'subscription': 'Подписка', 'certificate': 'Сертификат HTTPS',
          'disk': 'Диск', 'udp': 'UDP через ISP'}


def add_commands(commands):
    run = commands.add_parser('monitor', help='Run health checks and send Telegram alerts on changes')
    run.add_argument('--print', action='store_true', help='Only print the current results; send nothing')
    notify = commands.add_parser('notify', help='Configure Telegram alerts')
    notify.add_argument('action', choices=['setup', 'test', 'disable'])
    notify.add_argument('--chat-id', type=int, help='Skip chat discovery and use this chat ID')


def settings_path(vpn):
    return vpn.CONF / 'telegram.json'


def state_path(vpn):
    return vpn.STATE / 'monitor.json'


# --- Telegram ---------------------------------------------------------------------

def allowed(ip, nets):
    address = ipaddress.IPv4Address(ip)
    return any(address in ipaddress.IPv4Network(net) for net in nets)


def addresses(settings, nets):
    result = []
    for ip in list(settings.get('ips', [])) + list(FALLBACK_IPS):
        if ip not in result and allowed(ip, nets):
            result.append(ip)
    return result


def resolve_api(nets):
    try:
        found = {x[4][0] for x in socket.getaddrinfo(API_HOST, 443, socket.AF_INET, socket.SOCK_STREAM)}
    except OSError:
        return []
    return sorted(ip for ip in found if allowed(ip, nets))


def telegram(vpn, settings, method, payload=None, timeout=30):
    """POST to the Bot API from the alert UID; the token never appears in errors or logs."""
    body = json.dumps(payload or {}).encode()
    failure = 'no address'
    for ip in addresses(settings, vpn.TELEGRAM_NETS):
        raw = vpn.open_socket(settings.get('uid'))
        try:
            raw.settimeout(timeout)
            raw.connect((ip, 443))
            tls = ssl.create_default_context().wrap_socket(raw, server_hostname=API_HOST)
        except OSError as error:
            raw.close()
            failure = type(error).__name__
            continue
        conn = http.client.HTTPSConnection(API_HOST, 443, timeout=timeout)
        conn.sock = tls
        try:
            conn.request('POST', '/bot%s/%s' % (settings['token'], method), body,
                         {'Content-Type': 'application/json'})
            response = conn.getresponse()
            data = json.loads(response.read(2_000_000) or b'{}')
        except (OSError, ValueError, http.client.HTTPException) as error:
            failure = type(error).__name__
            continue
        finally:
            conn.close()
        if not data.get('ok'):
            raise vpn.Failure('Telegram API error: %s' % data.get('description', response.status))
        return data['result']
    raise vpn.Failure('Telegram API is unreachable (%s)' % failure)


def send(vpn, settings, message):
    return telegram(vpn, settings, 'sendMessage', {
        'chat_id': settings['chat_id'], 'text': message[:4000], 'disable_web_page_preview': True})


def load_settings(vpn):
    path = settings_path(vpn)
    if not path.exists():
        return None
    settings = vpn.load(path)
    settings['uid'] = vpn.load(vpn.RUNTIME).get('notify_uid')
    return settings


def ensure_notify_user(vpn):
    try:
        uid = pwd.getpwnam(vpn.NOTIFY_USER).pw_uid
    except KeyError:
        vpn.call(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent',
                  '--shell', '/usr/sbin/nologin', vpn.NOTIFY_USER])
        uid = pwd.getpwnam(vpn.NOTIFY_USER).pw_uid
    set_notify_uid(vpn, uid)
    return uid


def set_notify_uid(vpn, uid):
    config = vpn.load(vpn.RUNTIME)
    if config.get('notify_uid') == uid:
        return
    original = dict(config)
    if uid is None:
        config.pop('notify_uid', None)
    else:
        config['notify_uid'] = uid
    vpn.dump(vpn.RUNTIME, config)
    try:
        vpn.firewall_apply()
    except BaseException:
        vpn.dump(vpn.RUNTIME, original)
        vpn.firewall_apply()
        raise


def wait_for_chat(vpn, settings, seconds=180):
    deadline = time.monotonic() + seconds
    offset = None
    while time.monotonic() < deadline:
        request = {'timeout': 20, 'allowed_updates': ['message']}
        if offset is not None:
            request['offset'] = offset
        for update in telegram(vpn, settings, 'getUpdates', request, timeout=35):
            offset = update['update_id'] + 1
            chat = (update.get('message') or {}).get('chat') or {}
            if chat.get('type') == 'private':
                name = chat.get('username') or chat.get('first_name') or ''
                vpn.log('Found chat %s (%s).' % (chat['id'], name))
                return chat['id']
    raise vpn.Failure('No message reached the bot in time; repeat setup or pass --chat-id')


def notify_setup(vpn, args):
    token = getpass.getpass('Telegram bot token from @BotFather (input is hidden): ').strip()
    if not re.fullmatch(r'\d{5,15}:[A-Za-z0-9_-]{30,64}', token):
        raise vpn.Failure('This does not look like a Telegram bot token')
    uid = ensure_notify_user(vpn)
    settings = {'token': token, 'uid': uid, 'ips': resolve_api(vpn.TELEGRAM_NETS)}
    bot = telegram(vpn, settings, 'getMe')
    chat_id = args.chat_id
    if chat_id is None:
        vpn.log('Open Telegram and send any message to @%s now (waiting up to 3 minutes).' % bot['username'])
        chat_id = wait_for_chat(vpn, settings)
    settings['chat_id'] = chat_id
    domain = vpn.load(vpn.RUNTIME)['domain']
    send(vpn, settings, '✅ %s: уведомления подключены. Проверка каждые 2 минуты, '
                        'сообщу о сбоях и восстановлении.' % domain)
    vpn.dump(settings_path(vpn), {key: settings[key] for key in ('token', 'chat_id', 'ips')}, mode=0o600)
    vpn.systemd('enable', '--now', 'isp-vpn-monitor.timer')
    vpn.log('Telegram alerts are enabled. Test again any time: sudo isp-vpn notify test')


def notify_command(vpn, args):
    if args.action == 'setup':
        notify_setup(vpn, args)
    elif args.action == 'test':
        settings = load_settings(vpn)
        if settings is None:
            raise vpn.Failure('Telegram alerts are not configured: sudo isp-vpn notify setup')
        send(vpn, settings, '✅ %s: тестовое сообщение мониторинга.' % vpn.load(vpn.RUNTIME)['domain'])
        vpn.log('Sent.')
    else:
        vpn.systemd('disable', '--now', 'isp-vpn-monitor.timer', check=False)
        settings_path(vpn).unlink(missing_ok=True)
        set_notify_uid(vpn, None)
        vpn.log('Telegram alerts disabled; the direct Telegram firewall exception was removed.')


# --- Checks -----------------------------------------------------------------------

def last_line(result):
    lines = result.stderr.decode('utf-8', 'replace').strip().splitlines()
    return lines[-1][:200] if lines else 'exit %s' % result.returncode


def check_egress(vpn, config, name):
    """The exit answers through every local path that must use it, always with its own IP."""
    expected = config['exits'][name]['expected_exit']
    for proxy in vpn.exit_proxies(config, name):
        args = ['curl', '-q', '-4', '--noproxy', 'localhost' if proxy else '*', '--connect-timeout', '5',
                '--max-time', '20', '--fail', '--silent', '--show-error']
        result = vpn.call(args + (['--proxy', proxy] if proxy else []) + ['https://api.ipify.org'],
                          check=False, timeout=25)
        if result.returncode:
            return 'нет ответа через ISP (%s)' % last_line(result)
        seen = result.stdout.decode(errors='replace').strip()
        if seen != expected:
            return 'внешний IP %s вместо %s' % (seen[:64], expected)
    return None


def exit_checks(vpn, config):
    """(check name, function) per exit: the default exit keeps the historical names egress/udp."""
    import management
    checks = []
    for name in vpn.exit_names(config):
        suffix = '' if name == config['default'] else ':' + name
        checks.append(('egress' + suffix, lambda name=name: check_egress(vpn, config, name)))
        if vpn.exit_udp(config, name):
            port = vpn.DEFAULT_SOCKS if name == config['default'] else config['exits'][name]['socks']
            checks.append(('udp' + suffix,
                           lambda port=port: management.local_udp_check(vpn, port=port) and None))
    return checks


def check_https(vpn, domain, path, label):
    result = vpn.call(['curl', '-q', '--noproxy', '*', '--resolve', '%s:443:127.0.0.1' % domain,
                       '--max-time', '15', '--silent', '--output', '/dev/null', '--write-out', '%{http_code}',
                       'https://%s%s' % (domain, path)], check=False, timeout=20)
    code = result.stdout.decode(errors='replace').strip()
    return None if code == '200' else '%s отвечает HTTP %s' % (label, code or 'нет ответа')


def check_certificate(vpn):
    if not CERT.exists():
        return 'файл сертификата не найден'
    if vpn.call(['openssl', 'x509', '-checkend', str(CERT_WARN_DAYS * 86400), '-noout', '-in', CERT],
                check=False).returncode == 0:
        return None
    end = vpn.call(['openssl', 'x509', '-enddate', '-noout', '-in', CERT], check=False).stdout.decode().strip()
    return 'истекает меньше чем через %s дней (%s)' % (CERT_WARN_DAYS, end.partition('=')[2])


def check_disk():
    usage = shutil.disk_usage('/')
    percent = usage.used * 100 // usage.total
    return None if percent < DISK_WARN_PERCENT else 'занято %s%%' % percent


def units(vpn):
    names = list(vpn.UNITS) + list(EXTRA_UNITS)
    if Path('/etc/systemd/system/ssh-extra.service').exists():
        names.append('ssh-extra')
    return names


def run_checks(vpn):
    config = vpn.load_runtime()
    checks = [('unit:' + unit, lambda unit=unit: None if vpn.is_active(unit) else 'не запущена')
              for unit in units(vpn)]
    checks.append(('firewall', lambda: None if all(
        vpn.call(['nft', 'list', 'table', family, table], check=False).returncode == 0
        for family, table in (('inet', 'isp_vpn_guard'), ('ip', 'isp_vpn_redirect'))) else 'правила не загружены'))
    checks += exit_checks(vpn, config)
    checks.append(('https', lambda: check_https(vpn, config['domain'], '/dashboard/', '/dashboard/')))
    if vpn.ACCESS.exists():
        path = urllib.parse.urlsplit(vpn.load(vpn.ACCESS)['subscription']).path
        checks.append(('subscription', lambda: check_https(vpn, config['domain'], path, 'Подписка')))
    checks.append(('certificate', lambda: check_certificate(vpn)))
    checks.append(('disk', check_disk))

    def check(function):
        try:
            return function()
        except Exception as error:
            return str(error)[:200] if isinstance(error, vpn.Failure) else type(error).__name__

    # In parallel: several unreachable proxies must not push a run past the unit's time limit.
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [(name, pool.submit(check, function)) for name, function in checks]
        return {name: future.result() for name, future in futures}


def label(name):
    if name.startswith('unit:'):
        return 'Служба ' + name[5:]
    base, _, exit_name = name.partition(':')
    if exit_name and base in ('egress', 'udp'):
        return '%s, выход «%s»' % (LABELS[base], exit_name)
    return LABELS.get(name, name)


def duration(seconds):
    minutes = int(seconds // 60)
    if minutes < 60:
        return '%s мин' % max(minutes, 1)
    return '%s ч %s мин' % (minutes // 60, minutes % 60)


# --- State machine ----------------------------------------------------------------

def evaluate(state, results, now, boot_id, domain):
    """Update the persistent state; return the messages to deliver (pure, unit tested)."""
    checks = state.setdefault('checks', {})
    messages = list(state.get('outbox', []))
    if state.get('boot_id') and state['boot_id'] != boot_id:
        messages.append('🔄 %s: сервер перезагрузился.' % domain)
    state['boot_id'] = boot_id
    new, recovered = [], []
    for name, problem in results.items():
        entry = checks.get(name)
        if problem:
            entry = entry or {'since': now, 'count': 0, 'notified': False}
            entry.update(count=entry['count'] + 1, problem=problem)
            checks[name] = entry
            if entry['count'] >= FAILS_BEFORE_ALERT and not entry['notified']:
                entry['notified'] = True
                new.append(name)
        elif entry:
            if entry['notified']:
                recovered.append('• %s (не работало %s)' % (label(name), duration(now - entry['since'])))
            del checks[name]
    for name in [x for x in checks if x not in results]:
        del checks[name]
    failing = [name for name, entry in checks.items() if entry['notified']]
    if new:
        lines = ['• %s: %s' % (label(x), checks[x]['problem']) for x in failing]
        messages.append('🔴 %s: обнаружены проблемы\n%s' % (domain, '\n'.join(lines)))
        state['reminded'] = now
    elif failing and now - state.get('reminded', now) >= REMIND_AFTER:
        lines = ['• %s: %s (уже %s)' % (label(x), checks[x]['problem'], duration(now - checks[x]['since']))
                 for x in failing]
        messages.append('🟠 %s: проблемы сохраняются\n%s' % (domain, '\n'.join(lines)))
        state['reminded'] = now
    if recovered:
        messages.append('🟢 %s: восстановлено\n%s' % (domain, '\n'.join(recovered)))
    if not failing:
        state.pop('reminded', None)
    return messages


def monitor(vpn, args):
    settings = load_settings(vpn)
    if args.print:
        for name, problem in run_checks(vpn).items():
            vpn.log('%-42s %s' % (label(name), 'OK' if problem is None else 'FAIL: ' + problem))
        return
    if settings is None:
        return
    results = run_checks(vpn)
    path = state_path(vpn)
    state = vpn.load(path) if path.exists() else {}
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    messages = evaluate(state, results, time.time(), boot_id, vpn.load(vpn.RUNTIME)['domain'])
    state['outbox'] = []
    if messages:
        try:
            send(vpn, settings, '\n\n'.join(messages))
        except Exception as error:
            # Keep undelivered alerts for the next run.
            state['outbox'] = messages[-10:]
            vpn.log('Alert delivery failed: ' + (str(error) if isinstance(error, vpn.Failure)
                                                 else type(error).__name__))
    vpn.dump(path, state)


def dispatch(vpn, args):
    if args.command == 'monitor':
        monitor(vpn, args)
    else:
        notify_command(vpn, args)
