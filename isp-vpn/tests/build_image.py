"""Download the pinned sing-box and Xray releases (checksums verified) and build the QA image."""
from pathlib import Path
import hashlib
import importlib.util
import io
import json
import subprocess
import tarfile
import urllib.request
import zipfile

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('isp_vpn_pins', root / 'isp_vpn.py')
vpn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vpn)


def asset(repo, tag, name):
    request = urllib.request.Request(f'https://api.github.com/repos/{repo}/releases/tags/{tag}',
                                     headers={'User-Agent': 'isp-vpn-local-tests'})
    release = json.load(urllib.request.urlopen(request, timeout=30))
    item = next(x for x in release['assets'] if x['name'] == name)
    data = urllib.request.urlopen(item['browser_download_url'], timeout=180).read()
    assert item['digest'] == 'sha256:' + hashlib.sha256(data).hexdigest(), name
    return data


target = root / '.qa'
target.mkdir(exist_ok=True)
sing = f'sing-box-{vpn.SING_VERSION}-linux-amd64'
with tarfile.open(fileobj=io.BytesIO(asset('SagerNet/sing-box', 'v' + vpn.SING_VERSION, sing + '.tar.gz')),
                  mode='r:gz') as archive:
    (target / 'sing-box').write_bytes(archive.extractfile(sing + '/sing-box').read())
xray = target / 'xray'
xray.mkdir(exist_ok=True)
with zipfile.ZipFile(io.BytesIO(asset('XTLS/Xray-core', 'v' + vpn.XRAY_VERSION, 'Xray-linux-64.zip'))) as archive:
    for name, target_name in (('xray', 'xray-core'), ('geoip.dat', 'geoip.dat'), ('geosite.dat', 'geosite.dat')):
        (xray / target_name).write_bytes(archive.read(name))
# Same layout as download_xray() on the server: a compatibility shim in front of the core.
(xray / 'xray').write_bytes(vpn.XRAY_SHIM.encode())
print('Official sing-box %s and Xray %s archives verified by SHA256; no real credentials used.'
      % (vpn.SING_VERSION, vpn.XRAY_VERSION))
subprocess.run(['docker', 'build', '-q', '-t', 'isp-vpn-qa:local', '-f',
                str(root / 'tests' / 'Dockerfile'), str(root)], check=True)
