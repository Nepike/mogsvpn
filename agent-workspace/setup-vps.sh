#!/usr/bin/env bash
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

layout=$(docker compose config --format json | python3 -c '
import json, os, sys
from pathlib import Path

services = json.load(sys.stdin)["services"]
firefox, syncthing = services["firefox"], services["syncthing"]
uid, gid = str(os.getuid()), str(os.getgid())
if uid == "0" or (firefox["environment"]["USER_ID"], firefox["environment"]["GROUP_ID"]) != (uid, gid):
    sys.exit("Run as a non-root user and set WORKSPACE_UID and WORKSPACE_GID to id -u and id -g.")

def mount(service, destination):
    return next(Path(entry["source"]) for entry in service["volumes"] if entry["target"] == destination)

paths = [
    mount(firefox, "/config"),
    mount(firefox, "/run/ssh-firefox"),
    mount(syncthing, "/var/syncthing"),
    mount(syncthing, "/projects"),
]
checkout = Path.cwd().parent.resolve()
for path in paths:
    if checkout in (path.resolve(), *path.resolve().parents):
        sys.exit(f"Place runtime data outside the Git checkout: {path}")
    print(path)
print(firefox["image"])
')
mapfile -t paths <<< "$layout"
profile=${paths[0]}
firefox_run=${paths[1]}
sync_state=${paths[2]}
projects=${paths[3]}
firefox_image=${paths[4]}
password_file="$(dirname -- "$profile")/browser-password"
password_db="$profile/webauth-htpasswd"

browser_user=$(docker compose config --environment | sed -n 's/^BROWSER_USER=//p')
browser_user=${browser_user:-agent}
if [[ ! $browser_user =~ ^[a-zA-Z0-9_.-]+$ ]]; then
    printf 'BROWSER_USER must contain only letters, digits, dots, underscores or hyphens.\n' >&2
    exit 1
fi

chmod +x nginx-ssh-socket.sh
install -d -m 700 -- "$(dirname -- "$profile")" "$profile" "$firefox_run" "$sync_state"
mkdir -p -- "$projects"
python3 - "$projects" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
ignore = root / ".stignore"
shared = root / "sync-ignore.txt"
if shared.is_symlink() or (shared.exists() and not shared.is_file()):
    sys.exit("sync-ignore.txt must be a regular file.")
if root.is_symlink() or ignore.is_symlink():
    sys.exit("The project root and .stignore must not be symbolic links.")
current = ignore.read_text(encoding="utf-8-sig") if ignore.exists() else ""
with shared.open("ab"):
    pass
updated = current
if updated.splitlines()[:1] != ["/.setup"]:
    updated = "/.setup\n" + updated
if "#include sync-ignore.txt" not in updated.splitlines():
    updated = updated.rstrip("\n") + "\n#include sync-ignore.txt\n"
if updated != current:
    ignore.write_text(updated, encoding="utf-8")
PY
docker compose pull

if [[ ! -s "$password_db" ]]; then
    if [[ ! -s "$password_file" ]]; then
        openssl rand -hex 24 > "$password_file"
    fi
    chmod 600 -- "$password_file"
    docker run --rm -i --network none --entrypoint /opt/base/bin/htpasswd \
        "$firefox_image" -nBi "$browser_user" < "$password_file" > "$password_db.next"
    mv -- "$password_db.next" "$password_db"
fi

sync_config="$sync_state/config/config.xml"
pending_setup="$sync_state/.setup-pending"
if [[ ! -s "$sync_config" ]]; then
    touch "$pending_setup"
    docker compose run --rm --no-deps -T --user "$(id -u):$(id -g)" \
        --entrypoint /bin/syncthing syncthing generate --home /var/syncthing/config </dev/null
fi
if [[ -f "$pending_setup" ]]; then
    python3 - "$sync_config" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

path = Path(sys.argv[1])
tree = ET.parse(path)
options = tree.find("options")
for listen in options.findall("listenAddress"):
    options.remove(listen)
ET.SubElement(options, "listenAddress").text = "tcp://127.0.0.1:22000"
for name in ("natEnabled", "localAnnounceEnabled", "globalAnnounceEnabled", "announceLANAddresses", "relaysEnabled"):
    node = options.find(name)
    if node is None:
        node = ET.SubElement(options, name)
    node.text = "false"

pending = path.with_suffix(".xml.next")
tree.write(pending, encoding="utf-8")
pending.replace(path)
PY
    rm -- "$pending_setup"
fi

python3 - "$sync_config" <<'PY'
import sys
import xml.etree.ElementTree as ET

options = ET.parse(sys.argv[1]).find("options")
switches = ("natEnabled", "localAnnounceEnabled", "globalAnnounceEnabled", "relaysEnabled", "announceLANAddresses")
if options is None or [e.text for e in options.findall("listenAddress")] != ["tcp://127.0.0.1:22000"] or any(
    options.findtext(name) != "false" for name in switches
):
    sys.exit("Review existing Syncthing listenAddress, discovery, NAT and relay settings before starting.")
PY
docker compose up -d
docker compose ps
printf 'Firefox socket: %s/web.sock\n' "$firefox_run"
printf 'Syncthing socket: %s/gui.sock\n' "$sync_state"
printf 'Projects: %s\n' "$projects"
if [[ -s "$password_file" ]]; then
    printf 'Firefox password file: %s\n' "$password_file"
fi
