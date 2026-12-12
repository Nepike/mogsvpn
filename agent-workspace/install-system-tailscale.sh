#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $EUID == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
live=/usr/local/lib/isp-vpn/isp_vpn.py
candidate=../isp-vpn/isp_vpn.py
base=17d8f73def2bb1e14c82a1862a915bcb19efc74ff9accf77774d3e1af9718c0b
if ! cmp -s "$live" "$candidate" && [[ $(sha256sum "$live" | cut -d' ' -f1) != "$base" ]]; then
    echo 'Installed gateway differs from supported baseline. Review the firewall integration first.' >&2
    exit 1
fi
systemctl is-active --quiet isp-vpn-guard.service
iface=$(ip -4 route show default | awk '/ dev / {for(i=1;i<NF;i++) if($i=="dev")print $(i+1)}')
[[ $iface =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]
unit=workspace-tailscaled.service
if ! systemctl is-active --quiet "$unit" && [[ -n $(ss -Hlun 'sport = :41641') ]]; then
    echo 'UDP 41641 is in use' >&2; exit 1
fi
image=tailscale/tailscale:v1.106.4
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
stage=$(mktemp -d)
container=$(docker create "$image")
trap 'docker rm "$container" >/dev/null; rm -f "$stage/tailscale" "$stage/tailscaled"; rmdir "$stage"' EXIT
install -d /usr/local/lib/workspace-ts
restart_needed=false
for binary in tailscale tailscaled; do
    docker cp -L "$container:/usr/local/bin/$binary" "$stage/$binary"
    cmp -s "$stage/$binary" "/usr/local/lib/workspace-ts/$binary" && continue
    restart_needed=true
    install -m 755 "$stage/$binary" "/usr/local/lib/workspace-ts/$binary.next"
    mv -f "/usr/local/lib/workspace-ts/$binary.next" "/usr/local/lib/workspace-ts/$binary"
done
id workspace-ts >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin workspace-ts
install -d /etc/systemd/system/isp-vpn-guard.service.d /etc/isp-vpn
cat >/etc/systemd/system/workspacets.slice <<'UNIT'
[Unit]
Description=Workspace Tailscale transport sockets
DefaultDependencies=no
Before=isp-vpn-guard.service
UNIT
cat >/etc/systemd/system/isp-vpn-guard.service.d/workspace-ts.conf <<'UNIT'
[Unit]
Requires=workspacets.slice
After=workspacets.slice
UNIT
old_unit=$(sha256sum /etc/systemd/system/workspace-tailscaled.service 2>/dev/null || true)
cat >/etc/systemd/system/workspace-tailscaled.service <<'UNIT'
[Unit]
Description=Workspace Tailscale
Requires=isp-vpn-guard.service
After=isp-vpn-guard.service network-online.target
Wants=network-online.target
[Service]
Slice=workspacets.slice
User=workspace-ts
Group=workspace-ts
StateDirectory=workspace-ts
StateDirectoryMode=0700
RuntimeDirectory=workspace-ts
RuntimeDirectoryMode=0700
ExecStart=/usr/local/lib/workspace-ts/tailscaled --tun=userspace-networking --statedir=/var/lib/workspace-ts --socket=/run/workspace-ts/t.sock --port=41641
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
[Install]
WantedBy=multi-user.target
UNIT
if [[ $(sha256sum /etc/systemd/system/workspace-tailscaled.service) != "$old_unit" ]]; then restart_needed=true; fi
systemctl daemon-reload
systemctl start workspacets.slice
if ! cmp -s "$live" "$candidate"; then
    cp -p "$live" "$live.before-workspace-ts"
    install -m 644 "$candidate" "$live.next"
    mv "$live.next" "$live"
fi
printf '%s\n' "$iface" >/etc/isp-vpn/workspace-udp-interface
if ! /usr/local/bin/isp-vpn firewall apply; then
    rm -f /etc/isp-vpn/workspace-udp-interface
    /usr/local/bin/isp-vpn firewall apply
    exit 1
fi
systemctl enable "$unit"
if "$restart_needed"; then systemctl restart "$unit"; else systemctl start "$unit"; fi
/usr/local/lib/workspace-ts/tailscale --socket=/run/workspace-ts/t.sock up --hostname=vps-workspace --accept-dns=false --accept-routes=false --netfilter-mode=off
/usr/local/lib/workspace-ts/tailscale --socket=/run/workspace-ts/t.sock serve status
