#!/usr/bin/env python3
"""Add a persistent SSH listener on Ubuntu/Debian with systemd."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

UNIT = 'ssh-extra.service'
UNIT_PATH = Path('/etc/systemd/system') / UNIT
INSTALLED = Path('/usr/local/lib/ssh-extra/setup.py')
RUNTIME = Path('/etc/isp-vpn/runtime.json')


def run(args, check=True):
    return subprocess.run(args, capture_output=True, text=True, check=check)


def write(path, content, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def unit_text(port, guarded=False):
    dependency = 'Requires=isp-vpn-guard.service\nAfter=isp-vpn-guard.service\n' if guarded else ''
    return f'''# Managed by ssh-port-permanent.py
[Unit]
Description=Additional persistent SSH listener on port {port}
After=network.target
{dependency}
[Service]
Type=simple
ExecStartPre=/usr/sbin/sshd -t -p {port} -o ListenAddress=0.0.0.0:{port}
ExecStart=/usr/sbin/sshd -D -e -p {port} -o ListenAddress=0.0.0.0:{port} -o PidFile=/run/ssh-extra.pid
Restart=on-failure
RestartSec=3
RuntimeDirectory=sshd
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes

[Install]
WantedBy=multi-user.target
'''


def apply(port):
    if not Path('/run/systemd/system').exists() or not Path('/usr/sbin/sshd').exists():
        raise RuntimeError('Requires Ubuntu/Debian with systemd and openssh-server')
    if UNIT_PATH.exists() and 'Managed by ssh-port-permanent.py' not in UNIT_PATH.read_text():
        raise RuntimeError('An unrelated ssh-extra.service already exists')
    run(['/usr/sbin/sshd', '-t', '-p', str(port), '-o', f'ListenAddress=0.0.0.0:{port}'])
    temporary = run(['systemctl', 'is-active', '--quiet', 'isp-vpn-ssh-test'], check=False).returncode == 0
    ours = run(['systemctl', 'is-active', '--quiet', UNIT], check=False).returncode == 0
    if run(['ss', '-H', '-lnt', f'sport = :{port}']).stdout.strip() and not (ours or (temporary and port == 2222)):
        raise RuntimeError('The requested port is occupied by another service')
    guarded = RUNTIME.exists()
    if guarded:
        original = RUNTIME.read_text()
        config = json.loads(original)
        config['ssh_ports'] = sorted(set(config['ssh_ports'] + [port]))
        write(RUNTIME, json.dumps(config, indent=2) + '\n', 0o600)
        try:
            run(['/usr/local/bin/isp-vpn', 'firewall', 'apply'])
        except BaseException:
            write(RUNTIME, original, 0o600)
            run(['/usr/local/bin/isp-vpn', 'firewall', 'apply'], check=False)
            raise
    elif shutil.which('ufw') and 'Status: active' in run(['ufw', 'status']).stdout:
        run(['ufw', 'allow', f'{port}/tcp'])
    elif shutil.which('firewall-cmd') and run(['firewall-cmd', '--state'], check=False).returncode == 0:
        run(['firewall-cmd', '--permanent', f'--add-port={port}/tcp'])
        run(['firewall-cmd', f'--add-port={port}/tcp'])
    else:
        print(f'Check any custom firewall and provider security group for TCP/{port}.', flush=True)
    write(UNIT_PATH, unit_text(port, guarded), 0o644)
    run(['systemctl', 'daemon-reload'])
    if temporary and port == 2222:
        run(['systemctl', 'stop', 'isp-vpn-ssh-test'])
    run(['systemctl', 'enable', UNIT])
    run(['systemctl', 'restart', UNIT])
    for _ in range(20):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=1) as conn:
                if conn.recv(128).startswith(b'SSH-'):
                    break
        except OSError:
            time.sleep(.25)
    else:
        raise RuntimeError('The additional SSH listener did not become ready')
    if shutil.which('fail2ban-client') and run(['systemctl', 'is-active', '--quiet', 'fail2ban'], check=False).returncode == 0:
        write(Path('/etc/fail2ban/jail.d/ssh-extra.local'), f'''[ssh-extra]
enabled = true
filter = sshd
backend = systemd
journalmatch = _COMM=sshd
port = {port}
maxretry = 6
findtime = 86400
bantime = 3600
''', 0o644)
        result = run(['fail2ban-client', 'reload'], check=False)
        if result.returncode:
            print('SSH is ready. Review fail2ban configuration: its reload failed.', flush=True)
    print(f'READY: permanent SSH on TCP/{port}; service {UNIT} enabled at boot.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=2222)
    parser.add_argument('--apply', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo python3 ssh-port-permanent.py')
    if not 1024 <= args.port <= 65535:
        raise SystemExit('Use an additional port between 1024 and 65535')
    if args.apply:
        apply(args.port)
        return
    # A detached job survives closing a session provided by the temporary sshd.
    if Path(__file__).resolve() != INSTALLED:
        write(INSTALLED, Path(__file__).read_text(), 0o644)
    print('Starting persistent setup. A temporary port-2222 session may disconnect briefly.', flush=True)
    run(['systemd-run', '--collect', '--unit=ssh-extra-setup', '--property=Type=oneshot',
         '/usr/bin/python3', str(INSTALLED), '--apply', '--port', str(args.port)])
    print('Reconnect using the new port after a few seconds.', flush=True)
    print('Setup log: sudo journalctl -u ssh-extra-setup -n 40 --no-pager', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print('ERROR:', str(error), flush=True)
        raise SystemExit(1)
