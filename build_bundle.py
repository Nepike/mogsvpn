#!/usr/bin/env python3
"""Build isp-vpn-bundle.tar.gz (+ .sha256) from isp-vpn/ for upload to the server.

The archive is reproducible: LF line endings, one fixed mtime, zero uid/gid, sorted entries.
Secrets, Python caches and local test data are never included.

    python build_bundle.py [--output DIR]
"""
import argparse
import fnmatch
import gzip
import hashlib
import io
import os
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'isp-vpn'
NAME = 'isp-vpn-bundle.tar.gz'
EXECUTABLE = {'install.sh'}
SKIP_DIRS = {'__pycache__', '.qa', '.venv', 'venv'}
SECRETS = ('proxy.txt', '*proxy*.txt', '*access*.json', '*.env', '.env', '.env.*',
           '*.pem', '*.key', '*.sqlite3', '*.db', '*diagnostic*.txt')


def files():
    for path in sorted(SOURCE.rglob('*')):
        relative = path.relative_to(SOURCE)
        if not path.is_file() or SKIP_DIRS.intersection(relative.parts):
            continue
        if path.suffix in ('.pyc', '.pyo') or path.name.endswith('.tar.gz'):
            continue
        if any(fnmatch.fnmatch(path.name, pattern) for pattern in SECRETS):
            print('SKIP (secret):', relative.as_posix())
            continue
        yield path, relative


def content(path):
    data = path.read_bytes()
    if b'\0' in data:
        return data
    return data.replace(b'\r\n', b'\n')


def build(output):
    sources = list(files())
    # One timestamp for every entry: the newest source (or SOURCE_DATE_EPOCH). It keeps the archive
    # reproducible while still invalidating stale __pycache__ files on the server after any edit.
    stamp = int(os.environ.get('SOURCE_DATE_EPOCH') or max(path.stat().st_mtime for path, _ in sources))
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for path, relative in sources:
            data = content(path)
            info = tarfile.TarInfo('isp-vpn/' + relative.as_posix())
            info.size = len(data)
            info.mode = 0o755 if path.name in EXECUTABLE else 0o644
            info.mtime = stamp
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            archive.addfile(info, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=compressed, compresslevel=9, mtime=0) as stream:
        stream.write(payload.getvalue())
    output.mkdir(parents=True, exist_ok=True)
    target = output / NAME
    target.write_bytes(compressed.getvalue())
    digest = hashlib.sha256(compressed.getvalue()).hexdigest()
    (output / (NAME + '.sha256')).write_bytes(f'{digest}  {NAME}\n'.encode())
    print(f'{target} ({target.stat().st_size} bytes)')
    print('sha256', digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, default=ROOT, help='directory for the archive (default: repository root)')
    build(parser.parse_args().output.resolve())


if __name__ == '__main__':
    main()
