#!/usr/bin/env bash
# Run after boot as root. Observe the public interface during host and container lookups.
set -euo pipefail
[[ $EUID == 0 ]]
iface=$(ip -4 route show default | awk 'NR==1 {print $5}')
[[ -n $iface ]]
echo "Boot ID: $(cat /proc/sys/kernel/random/boot_id)"
for unit in isp-vpn-guard workspace-tailscaled workspace-firefox.socket workspace-sync.socket; do
    systemctl is-active --quiet "$unit" || { echo "Inactive: $unit" >&2; exit 1; }
done
expected=$(python3 -c 'import json; c=json.load(open("/etc/isp-vpn/runtime.json")); print(c["exits"][c["default"]]["expected_exit"] if "exits" in c else c["expected_exit"])')
failed=0
nft list table inet isp_vpn_guard | grep -E 'Workspace Tailscale|No direct Internet egress'
capture=$(mktemp)
log=$(mktemp)
pid=''
cleanup() {
    if [[ -n $pid ]]; then kill -INT "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    rm -f -- "$capture" "$log"
}
trap cleanup EXIT
tcpdump -ni "$iface" -Q out -U -w "$capture" 'dst port 53 or dst port 853' 2>"$log" &
pid=$!
for _ in {1..40}; do
    grep -q 'listening on' "$log" && break
    kill -0 "$pid" || { cat "$log" >&2; exit 1; }
    sleep .1
done
grep -q 'listening on' "$log"
probe=$(cat /proc/sys/kernel/random/uuid)
getent ahostsv4 "host-$probe.example.com" >/dev/null || true
if [[ -n ${1:-} ]]; then
    docker exec "$1" sh -c 'command -v getent >/dev/null'
    docker exec "$1" getent hosts "container-$probe.example.com" >/dev/null || true
fi
ip4=$(curl -4fsS --max-time 15 https://api.ipify.org)
printf 'Host HTTPS IPv4: %s\n' "$ip4"
[[ $ip4 == "$expected" ]] || { echo "Expected IPv4: $expected" >&2; failed=1; }
if ip6=$(curl -6fsS --max-time 8 https://api64.ipify.org); then
    failed=1
    printf 'Host HTTPS IPv6 path succeeded: %s\n' "$ip6"
else
    echo 'IPv6 HTTPS probe did not complete'
fi
sleep 1
kill -INT "$pid"; wait "$pid"; pid=''
count=$(tcpdump -nnr - < "$capture" | wc -l)
echo "Observed outbound port 53/853 packets: $count"
(( count == 0 )) || failed=1
cat "$log"
exit "$failed"
