#!/usr/bin/env bash
set -euo pipefail
# Existing separate Docker deployments: pass the Firefox socket and Syncthing container.
socket=$(realpath -e -- "${1:?Firefox Unix socket path required}")
container=${2:?Syncthing container name required}
[[ $EUID == 0 && -S $socket && $socket =~ ^/[a-zA-Z0-9_./-]+$ && $container =~ ^[a-zA-Z0-9_.-]+$ ]]
owner=$(stat -c %u "$socket")
[[ $owner != 0 ]]
docker inspect --type container "$container" >/dev/null
proxy=/usr/lib/systemd/systemd-socket-proxyd
test -x "$proxy"
install -d /usr/local/lib/workspace-ts
cat >/usr/local/lib/workspace-ts/sync-proxy <<EOF
#!/bin/bash
set -eu
pid=\$(/usr/bin/docker inspect --format '{{.State.Pid}}' '$container')
test "\$pid" -gt 1
exec /usr/bin/nsenter --target "\$pid" --net -- $proxy --exit-idle-time=30s 127.0.0.1:22000
EOF
chmod 755 /usr/local/lib/workspace-ts/sync-proxy
for entry in firefox:15800 sync:22001; do
    name=workspace-${entry%:*}
    cat >"/etc/systemd/system/$name.socket" <<EOF
[Unit]
Description=Local listener for $name
[Socket]
ListenStream=127.0.0.1:${entry#*:}
[Install]
WantedBy=sockets.target
EOF
done
cat >/etc/systemd/system/workspace-firefox.service <<EOF
[Service]
User=$owner
NoNewPrivileges=yes
ExecStart=$proxy --exit-idle-time=30s $socket
EOF
cat >/etc/systemd/system/workspace-sync.service <<EOF
[Unit]
After=docker.service
[Service]
ExecStart=/usr/local/lib/workspace-ts/sync-proxy
EOF
systemctl daemon-reload
systemctl enable --now workspace-firefox.socket workspace-sync.socket
ts=(/usr/local/lib/workspace-ts/tailscale --socket=/run/workspace-ts/t.sock)
"${ts[@]}" serve --bg --https=443 http://127.0.0.1:15800
"${ts[@]}" serve --bg --tcp=22000 tcp://127.0.0.1:22001
"${ts[@]}" serve status
