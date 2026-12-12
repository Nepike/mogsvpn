import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import urllib.parse
import urllib.request
sys.path.insert(0, '/tmp')
import isp_vpn as vpn

for _ in range(60):
    try:
        vpn.api('GET', '/api/admin')
    except urllib.error.HTTPError as error:
        if error.code == 401: break
    except OSError:
        pass
    time.sleep(.5)
else:
    raise AssertionError('Marzban did not become ready')

original = vpn.call
def local_exec(args, **kwargs):
    args = [str(x) for x in args]
    if args[:4] == ['docker', 'exec', '-i', vpn.CONTAINER]:
        args = args[4:]
    if args[:2] == ['docker', 'compose'] or args[0] in ('nginx', '/usr/local/bin/isp-sing-box'):
        # Host-only validators; the upgrade test below checks the rendered files instead.
        return subprocess.CompletedProcess(args, 0, b'', b'')
    return original(args, **kwargs)
vpn.call = local_exec
vpn.ACCESS = Path('/tmp/isp-test-access.json')
args = SimpleNamespace(domain='vpn.example.com', admin_user='qatestadmin', vpn_user='qatestuser')
user = vpn.configure_accounts(args)
access = vpn.load(vpn.ACCESS)
assert access['subscription'].startswith('https://vpn.example.com/sub/')
assert user['proxies']['vless']['flow'] == 'xtls-rprx-vision'
token = vpn.api('POST', '/api/admin/token', {'username': args.admin_user,
                'password': access['admin_password']}, form=True)['access_token']
core = vpn.api('GET', '/api/core', token=token)
assert core['started'] and core['version'] == vpn.XRAY_VERSION, core
hosts = vpn.api('GET', '/api/hosts', token=token)
assert hosts['vless'][0]['address'] == args.domain
assert hosts['vless'][0]['sni'] == vpn.REALITY_SNI
path = urllib.parse.urlsplit(access['subscription']).path
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open('http://127.0.0.1:8000' + path) as response:
    body = base64.b64decode(response.read()).decode()
assert 'vless://' in body and '@vpn.example.com:443' in body
assert 'sni=www.microsoft.com' in body and 'flow=xtls-rprx-vision' in body
with opener.open(urllib.request.Request('http://127.0.0.1:8000' + path,
                 headers={'Accept':'text/html'})) as response:
    assert 'text/html' in response.headers['Content-Type']
print('PASS: actual Marzban admin authentication, Host Settings, VLESS user, subscription URL, config and browser page')

import management
from unittest.mock import patch
with patch.object(management.getpass, 'getpass', return_value='qa-new-password-12345'):
    management.admin_set(vpn, SimpleNamespace(username='qarenamedadmin'))
renamed, new_token = management.login(vpn)
assert renamed['admin_user'] == 'qarenamedadmin'
with opener.open('http://127.0.0.1:8000' + path) as response:
    assert response.status == 200
management.user_command(vpn, SimpleNamespace(action='add', username='qa_second', days=7, gb=2))
second = vpn.api('GET', '/api/user/qa_second', token=new_token)
assert second['data_limit'] == 2 * 1024**3 and second['expire'] > time.time()
management.user_command(vpn, SimpleNamespace(action='select', username='qa_second', days=0, gb=0))
assert vpn.load(vpn.ACCESS)['vpn_user'] == 'qa_second'
management.user_command(vpn, SimpleNamespace(action='select', username='qatestuser', days=0, gb=0))
assert vpn.load(vpn.ACCESS)['vpn_user'] == 'qatestuser'
for action, expected in [('disable','disabled'), ('enable','active')]:
    management.user_command(vpn, SimpleNamespace(action=action, username='qa_second', days=0, gb=0))
    assert vpn.api('GET', '/api/user/qa_second', token=new_token)['status'] == expected
old_url = second['subscription_url']
old_uuid = second['proxies']['vless']['id']
time.sleep(1.1)
management.user_command(vpn, SimpleNamespace(action='revoke', username='qa_second', days=0, gb=0))
revoked = vpn.api('GET', '/api/user/qa_second', token=new_token)
assert revoked['subscription_url'] != old_url
assert revoked['proxies']['vless']['id'] != old_uuid
try:
    opener.open('http://127.0.0.1:8000' + urllib.parse.urlsplit(old_url).path)
except urllib.error.HTTPError as error:
    assert error.code in (403,404)
else:
    raise AssertionError('The revoked subscription URL is still usable')
print('PASS: admin rename/password, unchanged existing subscription, user limits, disable/enable and subscription revocation')

# Upgrade the configuration and Host Settings through the real API, preserving identity.
upgrade_data = Path('/tmp/upgrade-data')
upgrade_state = Path('/tmp/upgrade-state')
upgrade_base = Path('/tmp/upgrade-base')
upgrade_conf = Path('/tmp/upgrade-conf')
for directory in (upgrade_data, upgrade_state, upgrade_base, upgrade_conf):
    directory.mkdir()
(upgrade_data / 'xray_config.json').write_bytes(Path('/tmp/isp-test.json').read_bytes())
# An installation from the previous release: the image's bundled Xray and file-based nginx logs.
vpn.write(upgrade_base / 'compose.json', vpn.compose_config(vpn.MARZBAN_IMAGE, {'UVICORN_HOST': '127.0.0.1'}))
vpn.write(upgrade_conf / 'nginx.conf', 'error_log /var/log/nginx/isp-vpn-error.log warn;\n', 0o644)
pinned = Path(vpn.XRAY_MOUNT)

def local_xray_test(image, xray_dir, config):
    original([pinned / 'xray', 'run', '-test', '-config', 'stdin:'], input=json.dumps(config).encode(),
             env=dict(os.environ, XRAY_LOCATION_ASSET=str(pinned)))

def subscription():
    with opener.open('http://127.0.0.1:8000' + path) as response:
        return base64.b64decode(response.read()).decode()


def restart(*args, **kwargs):
    # `systemctl restart isp-vpn-marzban` stand-in: reload the rendered Xray config through the API.
    if args[:2] == ('restart', 'isp-vpn-marzban'):
        _, token = management.login(vpn)
        vpn.api('PUT', '/api/core/config', vpn.load(vpn.DATA / 'xray_config.json'), token=token)


before_uuid = vpn.api('GET', '/api/user/qatestuser', token=new_token)['proxies']['vless']['id']
with patch.multiple(vpn, DATA=upgrade_data, STATE=upgrade_state, BASE=upgrade_base, CONF=upgrade_conf,
                    RUNTIME=upgrade_state/'runtime.json', MANIFEST=upgrade_state/'transaction.json'):
    # A single-proxy installation from the previous release.
    legacy_proxy = {'host': '198.51.100.10', 'port': 1080, 'username': 'qa', 'password': 'qa-password'}
    vpn.dump(vpn.RUNTIME, {'domain': 'vpn.example.com', 'server_ip': '203.0.113.10', 'expected_exit': '1.1.1.1',
                           'uid': 999, 'ssh_ports': [22], 'dhcp_servers': [], 'proxy': legacy_proxy,
                           'udp': {'enabled': True, 'quic': False, 'relays': ['198.51.100.10']}})
    vpn.dump(upgrade_conf / 'sing-box.json', {'outbounds': [{'tag': 'isp'}]})
    vpn.dump(vpn.MANIFEST, {'status': 'committed'})
    with patch.object(vpn, 'systemd', side_effect=restart), patch.object(vpn, 'install_control'), \
            patch.object(vpn, 'verify') as verified, \
            patch.object(vpn, 'install_units'), patch.object(vpn, 'firewall_apply'), \
            patch.object(vpn, 'remove_old_xray'), patch.object(vpn, 'test_xray', side_effect=local_xray_test), \
            patch.object(vpn, 'download_xray', return_value=pinned), \
            patch.object(management.pwd, 'getpwnam', return_value=SimpleNamespace(pw_gid=os.getgid())):
        management.upgrade(vpn)
        assert verified.call_args.kwargs['user']['username'] == 'qatestuser'
    runtime = vpn.load_runtime()
    main = runtime['exits']['main']
    assert (main['proxy'], main['port'], main['socks'], main['label']) == (legacy_proxy, 2053, 11001, 'MAIN'), main
    assert runtime['client_udp'] == {'enabled': True, 'quic': False}
    assert vpn.load(vpn.RUNTIME)['proxy'] == legacy_proxy
    assert vpn.load(upgrade_conf / 'sing-box.json')['route']['final'] == 'isp-main'
    hosts = vpn.api('GET', '/api/hosts', token=new_token)
    assert hosts['exit-main'][0]['port'] == 2053 and hosts['exit-main'][0]['remark'] == 'MAIN', hosts
    body = subscription()
    assert body.count('vless://') == 1 and '@203.0.113.10:443' in body and '@203.0.113.10:2053' not in body, body
    service = vpn.load(upgrade_base / 'compose.json')['services']['marzban']
    assert service['environment']['XRAY_EXECUTABLE_PATH'] == vpn.XRAY_MOUNT + '/xray'
    assert '%s:%s:ro' % (pinned, vpn.XRAY_MOUNT) in service['volumes']
    assert 'error_log stderr warn;' in (upgrade_conf / 'nginx.conf').read_text()
    consolidated = vpn.api('GET', '/api/hosts', token=new_token)['vless']
    assert len(consolidated) == 1
    assert consolidated[0]['address'] == '203.0.113.10'
    assert consolidated[0]['sni'] == 'www.microsoft.com'
    assert vpn.api('GET', '/api/user/qatestuser', token=new_token)['proxies']['vless']['id'] == before_uuid
    with opener.open('http://127.0.0.1:8000' + path) as response:
        assert response.status == 200
    print('PASS: upgrade switches to the pinned Xray core and journald logs, keeps IP/SNI, UUID and '
          'subscription URL; the single proxy becomes exit "main" with its own port')

    # A second exit: existing users get it automatically (Marzban stores excluded inbounds).
    runtime['exits']['de'] = {'proxy': dict(legacy_proxy, username='qa-de'), 'expected_exit': '192.0.2.99',
                              'label': vpn.flag('DE') + ' DE'}
    vpn.assign_ports(runtime, 'de')
    vpn.save_runtime(runtime)
    vpn.dump(vpn.DATA / 'xray_config.json', vpn.apply_exits(vpn.load(vpn.DATA / 'xray_config.json'), runtime))
    restart('restart', 'isp-vpn-marzban')
    vpn.sync_hosts(new_token, runtime)
    body = subscription()
    assert body.count('vless://') == 2 and '@203.0.113.10:2083' in body, body
    assert urllib.parse.quote(vpn.flag('DE') + ' DE') in body, body
    tags = ['exit-de', 'exit-main', 'vless']
    assert sorted(vpn.api('GET', '/api/user/qatestuser', token=new_token)['inbounds']['vless']) == tags
    management.user_command(vpn, SimpleNamespace(action='add', username='qa_third', days=0, gb=0))
    assert sorted(vpn.api('GET', '/api/user/qa_third', token=new_token)['inbounds']['vless']) == tags
    # Excluded in the panel: other users keep that choice, the checked user gets every exit back.
    vpn.api('PUT', '/api/user/qa_second', {'inbounds': {'vless': ['vless']}}, token=new_token)
    assert vpn.api('GET', '/api/user/qa_second', token=new_token)['inbounds']['vless'] == ['vless']
    assert sorted(vpn.ensure_user_exits(new_token, 'qa_second', runtime)['inbounds']['vless']) == tags
    # Panel edits survive a sync: the 443 name, a switched-off exit profile, its fingerprint.
    hosts = vpn.api('GET', '/api/hosts', token=new_token)
    hosts['vless'][0]['remark'] = 'Могсим VPN'
    hosts['exit-de'][0].update(is_disabled=True, fingerprint='firefox')
    vpn.api('PUT', '/api/hosts', hosts, token=new_token)
    vpn.sync_hosts(new_token, runtime)
    hosts = vpn.api('GET', '/api/hosts', token=new_token)
    assert hosts['vless'][0]['remark'] == 'Main · MAIN', hosts
    assert hosts['exit-de'][0]['is_disabled'] and hosts['exit-de'][0]['fingerprint'] == 'firefox', hosts
    body = subscription()
    assert body.count('vless://') == 1 and urllib.parse.quote('Main · MAIN') in body and ':2083' not in body, body
    # Rename de -> jp: same port, the panel settings move to the new inbound.
    current = vpn.api('GET', '/api/hosts', token=new_token)
    runtime['exits']['jp'] = runtime['exits'].pop('de')
    vpn.save_runtime(runtime)
    vpn.dump(vpn.DATA / 'xray_config.json', vpn.apply_exits(vpn.load(vpn.DATA / 'xray_config.json'), runtime))
    restart('restart', 'isp-vpn-marzban')
    vpn.sync_hosts(new_token, runtime, current=current, renamed={'exit-jp': 'exit-de'})
    hosts = vpn.api('GET', '/api/hosts', token=new_token)
    assert 'exit-de' not in hosts and hosts['exit-jp'][0]['port'] == 2083 and hosts['exit-jp'][0]['is_disabled']
    assert 'exit-jp' in vpn.api('GET', '/api/user/qatestuser', token=new_token)['inbounds']['vless']
    hosts['exit-jp'][0]['is_disabled'] = False
    vpn.api('PUT', '/api/hosts', hosts, token=new_token)
    assert subscription().count('vless://') == 2
    runtime['exits']['de'] = runtime['exits'].pop('jp')
    vpn.save_runtime(runtime)
    # Removing an exit removes its inbound and profile; unknown Host Settings are never sent.
    del runtime['exits']['de']
    vpn.save_runtime(runtime)
    vpn.dump(vpn.DATA / 'xray_config.json', vpn.apply_exits(vpn.load(vpn.DATA / 'xray_config.json'), runtime))
    restart('restart', 'isp-vpn-marzban')
    vpn.sync_hosts(new_token, runtime)
    assert subscription().count('vless://') == 1
print('PASS: exits on real Marzban: per-exit profiles, automatic access for existing and new users, removal')
