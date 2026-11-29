#!/usr/bin/env python3
"""Build the bundle and upload it (plus optional extra files) to the server over SSH.

Connection settings come from .env next to this script (see .env.example):

    python deploy.py                              # bundle only
    python deploy.py ops/server-maintenance.sh    # bundle + extra files
    python deploy.py --no-build proxy.txt         # upload without rebuilding
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import build_bundle  # noqa: E402


def load_env(path):
    values = {}
    if path.exists():
        for line in path.read_text(encoding='utf-8-sig').splitlines():
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, _, value = line.partition('=')
            values[key.strip()] = value.strip().strip('"').strip("'")
    # Real environment variables override the file.
    values.update({key: os.environ[key] for key in KEYS if os.environ.get(key)})
    return values


KEYS = ('VPN_DOMAIN', 'SSH_HOST', 'SSH_PORT', 'SSH_USER', 'SSH_KEY')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('files', nargs='*', type=Path, help='extra files to upload to the home directory')
    parser.add_argument('--no-build', action='store_true', help='upload the existing bundle')
    parser.add_argument('--env', type=Path, default=ROOT / '.env', help='settings file (default: .env)')
    args = parser.parse_args()

    env = load_env(args.env)
    missing = [key for key in ('SSH_HOST', 'SSH_USER') if not env.get(key)]
    if missing:
        raise SystemExit('Set %s in %s (copy .env.example)' % (', '.join(missing), args.env))
    port = env.get('SSH_PORT') or '22'
    options = ['-P', port]
    if env.get('SSH_KEY'):
        options += ['-i', os.path.expanduser(env['SSH_KEY'])]

    if not args.no_build:
        build_bundle.build(ROOT)
    bundle = ROOT / build_bundle.NAME
    uploads = [bundle, ROOT / (build_bundle.NAME + '.sha256'), *args.files]
    for path in uploads:
        if not path.is_file():
            raise SystemExit('File not found: %s' % path)
    target = '%s@%s:~/' % (env['SSH_USER'], env['SSH_HOST'])
    subprocess.run(['scp', *options, *map(str, uploads), target], check=True)

    ssh = ['ssh', '-p', port] + (['-i', env['SSH_KEY']] if env.get('SSH_KEY') else [])
    print('\nUploaded. Next, on the server:')
    print('  ' + ' '.join(shlex.quote(x) for x in ssh + ['%s@%s' % (env['SSH_USER'], env['SSH_HOST'])]))
    print('  sha256sum -c isp-vpn-bundle.tar.gz.sha256 && tar -xzf isp-vpn-bundle.tar.gz')
    if any(path.name == 'server-maintenance.sh' for path in args.files):
        print('  tmux new -s maint')
        print('  sudo bash ~/server-maintenance.sh')
    else:
        print('  sudo python3 ~/isp-vpn/isp_vpn.py upgrade      # update an installed server')
        domain = env.get('VPN_DOMAIN') or 'vpn.example.com'
        print('  sudo --preserve-env=SSH_CONNECTION bash ~/isp-vpn/install.sh '
              '--proxy-file ~/proxy.txt --domain %s      # fresh install' % domain)


if __name__ == '__main__':
    main()
