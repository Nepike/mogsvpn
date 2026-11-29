#!/usr/bin/env bash
# LEGACY: first draft Marzban setup with DIRECT internet egress, superseded by isp-vpn
# (see legacy/README.md). Kept for history; do not run it on an isp-vpn server.
#
# marzban_vpn.sh - install Marzban VPN panel (sqlite, host network) + VLESS-Reality inbound
# after: paste the printed vless:// link into Hiddify/Throne (internet goes through this VPS)
# dashboard reachable only via SSH tunnel: ssh -L 8000:127.0.0.1:8000 USER@SERVER
# run: sudo bash marzban_vpn.sh
set -u

log()  { echo "==> $*"; }
warn() { echo "!!  $*"; }

if [ "$(id -u)" -ne 0 ]; then echo "please run: sudo bash marzban_vpn.sh"; exit 1; fi
command -v apt-get >/dev/null || { echo "apt-get not found, unsupported OS"; exit 1; }

RESUME=0
if [ -d /opt/marzban ]; then
  RESUME=1
  warn "Marzban is already installed at /opt/marzban - resuming after the install stage"
fi

BK=/root/marzban-setup-$(date +%Y%m%d-%H%M%S)
ILOG=/var/log/marzban-setup-install.log
mkdir -p "$BK"

find_cid() {
  local c
  c=$(docker ps --format '{{.Names}}' 2>/dev/null | grep -iE '^marzban' | head -1)
  [ -n "$c" ] || c=$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -iE '^marzban' | head -1)
  echo "$c"
}

ensure_container() {
  local cid
  cid=$(find_cid)
  [ -z "$cid" ] && return 1
  if ! docker ps --format '{{.Names}}' | grep -qx "$cid"; then
    log "container '$cid' is stopped - starting it"
    docker start "$cid" >>"$ILOG" 2>&1 || return 1
  fi
  return 0
}

restart_container() {
  local cid
  cid=$(find_cid)
  [ -n "$cid" ] || { warn "no marzban container to restart"; return 1; }
  docker restart "$cid" >>"$ILOG" 2>&1
}

echo
echo "==================== BEFORE ===================="
free -h | sed -n '1,3p'
df -h / | sed -n '1,2p'
echo "-- ports 8000/443 currently:"
ss -tln | grep -E ':(8000|443)\b' || echo "   (free)"
UFW_ON=0
if command -v ufw >/dev/null && ufw status 2>/dev/null | head -1 | grep -qi 'Status: *active'; then UFW_ON=1; fi
echo "-- ufw: $([ "$UFW_ON" -eq 1 ] && echo active || echo 'inactive or not installed')"

VP_PORT=443
if ss -tlnp | grep ':443\b' | grep -vqE 'xray|docker|marzban'; then
  VP_PORT=2053
  warn "port 443 busy, Reality will listen on $VP_PORT instead"
fi

PUBIP=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.*src \([0-9.]*\).*/\1/p' | head -1)
[ -n "$PUBIP" ] || { warn "could not auto-detect public IP, links may need manual fix"; PUBIP="YOUR_SERVER_IP"; }
log "public IP for client configs: $PUBIP"

command -v jq >/dev/null || apt-get install -y -qq jq

if [ "$UFW_ON" -eq 1 ]; then
  log "ufw is active -> opening inbound tcp/$VP_PORT for the VPN"
  ufw allow "${VP_PORT}/tcp" >/dev/null && log "ufw rule added: ${VP_PORT}/tcp" || warn "failed to add ufw rule"
fi

if [ "$RESUME" -eq 0 ]; then
echo
echo "==================== INSTALL ===================="
MURL="https://github.com/Gozargah/Marzban-scripts/raw/master/marzban.sh"
MJSD="https://cdn.jsdelivr.net/gh/Gozargah/Marzban-scripts@master/marzban.sh"
if curl -fsSL "$MURL" -o /tmp/marzban.sh || curl -fsSL "$MJSD" -o /tmp/marzban.sh; then
  log "running official installer (docker + sqlite build); it tails logs at the end, 9-min cap is expected"
  timeout 540 bash /tmp/marzban.sh install </dev/null >"$ILOG" 2>&1
  rc=$?
  tail -20 "$ILOG"
  if [ "$rc" -eq 124 ]; then log "installer reached log-tailing phase (expected)";
  elif [ "$rc" -ne 0 ]; then warn "installer returned rc=$rc, full log: $ILOG"; fi
else
  echo "could not download marzban.sh from github/jsdelivr - paste me this error"; exit 1
fi
fi

# CRITICAL FIX: start container if it exists but is stopped
ensure_container || warn "no marzban container found yet - will wait for it to appear"

log "waiting for panel on 127.0.0.1:8000"
up=0
for i in $(seq 1 90); do
  code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/dashboard/ 2>/dev/null)
  if [ "$code" = 200 ] || [ "$code" = 307 ]; then up=1; break; fi
  if [ "$i" -eq 40 ] && [ -f /opt/marzban/docker-compose.yml ]; then
    log "attempting compose up as fallback"
    (cd /opt/marzban && docker compose -p marzban up -d) >>"$ILOG" 2>&1 || \
      docker-compose -f /opt/marzban/docker-compose.yml -p marzban up -d >>"$ILOG" 2>&1 || \
      marzban up -n >>"$ILOG" 2>&1 || true
  fi
  sleep 2
done
if [ "$up" -ne 1 ]; then
  warn "panel did not answer on :8000"
  docker ps -a | head -8
  CID=$(find_cid)
  [ -n "$CID" ] && docker logs --tail 40 "$CID" 2>&1
  echo "paste me everything above"; exit 1
fi
log "panel is up"

echo
echo "==================== PANEL CONFIG ===================="
cp -a /opt/marzban/.env "$BK/env.orig"
sed -i 's/^UVICORN_HOST *= *.*/UVICORN_HOST = "127.0.0.1"/' /opt/marzban/.env
grep -q '^UVICORN_HOST *= *"127.0.0.1"' /opt/marzban/.env || echo 'UVICORN_HOST = "127.0.0.1"' >> /opt/marzban/.env
sed -i "s|^# *SERVER_NAME *=.*|SERVER_NAME = \"$PUBIP\"|" /opt/marzban/.env
grep -q '^SERVER_NAME' /opt/marzban/.env || echo "SERVER_NAME = \"$PUBIP\"" >> /opt/marzban/.env
log "panel now binds to 127.0.0.1 only (open it via SSH tunnel); SERVER_NAME=$PUBIP"

echo
echo "==================== REALITY CONFIG ===================="
CID=$(find_cid)
[ -n "$CID" ] || { warn "marzban container name not found"; CID=marzban-marzban-1; }
log "marzban container: $CID"

EKEYS=$(jq -r '(.inbounds[0].streamSettings.realitySettings.privateKey // empty), (.inbounds[0].streamSettings.realitySettings.shortIds[0] // empty)' /var/lib/marzban/xray_config.json 2>/dev/null)
EPRV=$(echo "$EKEYS" | sed -n '1p'); ESID=$(echo "$EKEYS" | sed -n '2p')
if [ -n "$EPRV" ] && [ -n "$ESID" ]; then
  PRV=$EPRV; SID=$ESID
  log "reusing existing Reality keys (client links stay valid across reruns)"
else
KEYS=$(docker exec "$CID" xray x25519 2>/dev/null)
if [ -z "$KEYS" ]; then KEYS=$(docker exec "$CID" sh -c 'xray x25519 || /usr/local/bin/xray x25519 || /usr/bin/xray x25519' 2>/dev/null); fi
if [ -z "$KEYS" ]; then
  log "generating x25519 keys with container python"
  rm -f /tmp/marzban-keygen-err
  KEYS=$(docker exec "$CID" python3 -c "
import base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import PrivateFormat, PublicFormat
k = X25519PrivateKey.generate()
print('Private Key: ' + base64.urlsafe_b64encode(k.private_bytes(PrivateFormat.Raw, PublicFormat.Raw)).decode().rstrip('='))
print('Public Key: ' + base64.urlsafe_b64encode(k.public_key().public_bytes(PublicFormat.Raw)).decode().rstrip('='))
" 2>/tmp/marzban-keygen-err)
fi
PRV=$(echo "$KEYS" | awk '/Private Key:/{print $3}')
PUB=$(echo "$KEYS" | awk '/Public Key:/{print $3}')
SID=$(tr -dc 'a-f0-9' < /dev/urandom | head -c 8)
if [ -z "$PRV" ] || [ -z "$PUB" ]; then
  warn "key generation failed inside container '$CID', python error was:"
  cat /tmp/marzban-keygen-err 2>/dev/null
  warn "trying host openssl as last resort"
  command -v openssl >/dev/null || apt-get install -y -qq openssl
  openssl genpkey -algorithm x25519 -out /tmp/marzban_x25519.key 2>/dev/null
  openssl pkey -in /tmp/marzban_x25519.key -outform DER -out /tmp/marzban_x25519.prv.der 2>/dev/null
  openssl pkey -in /tmp/marzban_x25519.key -pubout -outform DER -out /tmp/marzban_x25519.pub.der 2>/dev/null
  OUT=$(python3 - <<'PY' 2>/dev/null
import base64
p = open('/tmp/marzban_x25519.prv.der', 'rb').read()[-32:]
u = open('/tmp/marzban_x25519.pub.der', 'rb').read()[-32:]
b = lambda x: base64.urlsafe_b64encode(x).decode().rstrip('=')
print(b(p), b(u))
PY
)
  PRV=$(echo "$OUT" | awk '{print $1}')
  PUB=$(echo "$OUT" | awk '{print $2}')
fi
if [ -z "$PRV" ] || [ -z "$PUB" ]; then
  warn "could not generate x25519 keys - paste me this output"; exit 1
fi
fi
[ -f /var/lib/marzban/xray_config.json ] && cp -a /var/lib/marzban/xray_config.json "$BK/xray_config.orig"

cat > /var/lib/marzban/xray_config.json <<EOF
{
  "log": { "loglevel": "warning" },
  "routing": { "rules": [ { "ip": [ "geoip:private" ], "outboundTag": "BLOCK", "type": "field" } ] },
  "api": { "tag": "api", "services": [ "HandlerService", "LoggerService", "StatsService" ] },
  "stats": {},
  "inbounds": [
    {
      "tag": "vless",
      "listen": "0.0.0.0",
      "port": $VP_PORT,
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "1.1.1.1:443",
          "xver": 0,
          "serverNames": [ "www.microsoft.com" ],
          "privateKey": "$PRV",
          "shortIds": [ "$SID" ]
        }
      },
      "sniffing": { "enabled": true, "destOverride": [ "http", "tls", "quic" ] },
      "api": { "tag": "api", "enable": true }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "DIRECT" },
    { "protocol": "blackhole", "tag": "BLOCK" }
  ],
  "settings": { "api": { "tag": "api", "services": [ "HandlerService" ], "enable": true } }
}
EOF
log "wrote Reality inbound: $PUBIP:$VP_PORT masquerading as www.microsoft.com (orig config saved to $BK)"

restart_container || warn "restart failed (see $ILOG)"

log "waiting for xray to listen on :$VP_PORT"
xup=0
for _ in $(seq 1 45); do
  if ss -tln | grep -q ":$VP_PORT\b"; then xup=1; break; fi
  sleep 2
done
[ "$xup" -eq 1 ] || warn "xray not listening on :$VP_PORT yet"

echo
echo "==================== ADMINS AND USER ===================="
ADMUSER=marzban-admin
APW=$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 16)
TOKEN=""

# 1) try legacy admin/admin
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/admin/token -d 'username=admin' -d 'password=admin' 2>/dev/null | jq -r '.access_token // empty' 2>/dev/null)
[ -n "$TOKEN" ] && { log "authenticated with legacy 'admin/admin' (leaving it alone)"; ADMUSER=admin; APW=admin; }

# 2) try saved credentials from previous runs
if [ -z "$TOKEN" ]; then
  for PREV in $(ls -t /root/marzban-setup-*/credentials.txt 2>/dev/null | grep -v "^$BK/"); do
    OLD=$(sed -n 's|^panel admin: \([^ ]*\) / \(.*\)$|\1 \2|p' "$PREV" | head -1)
    OLDU=${OLD% *}; OLDP=${OLD#* }
    if [ -n "$OLDU" ] && [ -n "$OLDP" ]; then
      T=$(curl -s -X POST http://127.0.0.1:8000/api/admin/token -d "username=$OLDU" -d "password=$OLDP" 2>/dev/null | jq -r '.access_token // empty' 2>/dev/null)
      if [ -n "$T" ]; then
        TOKEN=$T; ADMUSER=$OLDU; APW=$OLDP
        log "reusing admin '$ADMUSER' from $PREV (not touching it)"
        break
      fi
    fi
  done
fi

# 3) try $MARZBAN_ADMIN_PASSWORD from env if set
if [ -z "$TOKEN" ] && [ -n "${MARZBAN_ADMIN_PASSWORD:-}" ]; then
  for U in "$ADMUSER" admin; do
    T=$(curl -s -X POST http://127.0.0.1:8000/api/admin/token -d "username=$U" -d "password=$MARZBAN_ADMIN_PASSWORD" 2>/dev/null | jq -r '.access_token // empty' 2>/dev/null)
    if [ -n "$T" ]; then
      TOKEN=$T; ADMUSER=$U; APW=$MARZBAN_ADMIN_PASSWORD
      log "authenticated as '$ADMUSER' using \$MARZBAN_ADMIN_PASSWORD"
      break
    fi
  done
fi

# 4) admin exists but we can't authenticate -> reset password (don't recreate)
if [ -z "$TOKEN" ]; then
  if docker exec "$CID" marzban-cli admin list 2>/dev/null | grep -qw "$ADMUSER"; then
    log "admin '$ADMUSER' exists but no matching credentials - resetting its password (not recreating)"
    docker exec "$CID" marzban-cli admin edit --password "$APW" "$ADMUSER" </dev/null >"$BK/admedit.log" 2>&1
    cat "$BK/admedit.log"
    TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/admin/token -d "username=$ADMUSER" -d "password=$APW" 2>/dev/null | jq -r '.access_token // empty' 2>/dev/null)
  fi
fi

# 5) no admin at all -> create one
if [ -z "$TOKEN" ]; then
  log "creating new sudo admin '$ADMUSER'"
  docker exec -e MARZBAN_ADMIN_PASSWORD="$APW" \
    "$CID" marzban-cli admin create --sudo "$ADMUSER" </dev/null >"$BK/admcreate.log" 2>&1
  cat "$BK/admcreate.log"
  TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/admin/token -d "username=$ADMUSER" -d "password=$APW" 2>/dev/null | jq -r '.access_token // empty' 2>/dev/null)
fi

# 6) bail with instructions
if [ -z "$TOKEN" ]; then
  warn "could not obtain API token. run manually:"
  echo "  sudo docker exec $CID marzban-cli admin list"
  echo "  sudo docker exec $CID marzban-cli admin create --sudo"
  echo "  sudo docker exec $CID marzban-cli admin edit --password NEWPASS $ADMUSER"
  exit 1
fi

sed -i '/^SUDO_USERNAME/d;/^SUDO_PASSWORD/d' /opt/marzban/.env 2>/dev/null || true
log "panel admin ready: '$ADMUSER' (sudo)"

VUSER=vpn-user
VPUUID=$(cat /proc/sys/kernel/random/uuid)
get_sid() { sed -n 's/.*[?&]sid=\([^&#]*\).*/\1/p' <<<"$1" | head -1; }

URESP=$(curl -s -X POST http://127.0.0.1:8000/api/user \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$VUSER\",\"proxies\":{\"vless\":{\"id\":\"$VPUUID\",\"flow\":\"xtls-rprx-vision\",\"password\":\"$SID\"}},\"inbounds\":{\"vless\":[\"vless\"]}}")
LINK=$(echo "$URESP" | jq -r '.links[0] // empty' 2>/dev/null)
SUBURL=$(echo "$URESP" | jq -r '.subscription_url // empty' 2>/dev/null)
LASTRESP="$URESP"

# FIX: if empty or sid mismatch -> PUT to sync shortId into the user's vless proxy
if [ -z "$LINK" ] || [ "$(get_sid "$LINK")" != "$SID" ]; then
  log "user '$VUSER' not synced (empty/mismatched sid) - PUT to sync"
  CUR=$(curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8000/api/user/$VUSER" 2>/dev/null)
  UUU=$(echo "$CUR" | jq -r '.proxies.vless.id // empty' 2>/dev/null)
  [ -n "$UUU" ] || UUU=$VPUUID
  URESP2=$(curl -s -X PUT "http://127.0.0.1:8000/api/user/$VUSER" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"proxies\":{\"vless\":{\"id\":\"$UUU\",\"flow\":\"xtls-rprx-vision\",\"password\":\"$SID\"}},\"inbounds\":{\"vless\":[\"vless\"]}}")
  LINK=$(echo "$URESP2" | jq -r '.links[0] // empty' 2>/dev/null)
  SUBURL=$(echo "$URESP2" | jq -r '.subscription_url // empty' 2>/dev/null)
  LASTRESP="$URESP2"
fi

if [ -z "$LINK" ] || [ "$(get_sid "$LINK")" != "$SID" ]; then
  warn "user '$VUSER' still not synced with sid=$SID"
  echo "last API response: $LASTRESP"
fi

CFILE=$BK/credentials.txt
{
  echo "generated $(date)"
  echo "panel admin: $ADMUSER / $APW"
  echo "vpn user:    $VUSER"
  echo "link:        $LINK"
  echo "sub:         $SUBURL"
} >"$CFILE"
chmod 600 "$CFILE"

echo
echo "==================== RESULT ===================="
systemctl is-active docker 2>/dev/null || true
echo "-- listeners:"
ss -tlnp | grep -E ':(8000|'"$VP_PORT"')\b' || echo "   (none)"
echo "-- docker stats:"
docker stats --no-stream 2>/dev/null | sed -n '1,5p'
[ -s /var/lib/marzban/logs/xray.log ] && { echo "-- xray log tail:"; tail -5 /var/lib/marzban/logs/xray.log; }
if [ "$xup" -ne 1 ]; then
  echo "-- recent container log:"
  grep -E '^XRAY_JSON|^SQLALCHEMY_DATABASE_URL' /opt/marzban/.env
  docker logs --tail 30 "$CID" 2>&1 | tail -20
fi

echo
echo "==================== DONE ===================="
if [ "$xup" = 1 ] && [ -n "$LINK" ]; then
  cat <<DONE

It is up.

1) Your VPN config (paste into Hiddify or Throne as a new profile, works right away):
$LINK

2) Dashboard (create/limit users later), open via SSH tunnel from Windows:
   ssh -L 8000:127.0.0.1:8000 USER@SERVER
   http://localhost:8000/dashboard/
   admin: $ADMUSER  password: $APW  (also in $CFILE)

3) Auto-updating subscription link (full form):
   http://$PUBIP:8000$SUBURL
   panel is bound to 127.0.0.1, so right now it only answers from the VPS or via the SSH tunnel above
   (as http://localhost:8000$SUBURL). to let phones refresh subscriptions directly, run:
   sudo sed -i 's/^UVICORN_HOST *= *.*/UVICORN_HOST = "0.0.0.0"/' /opt/marzban/.env
   sudo docker restart $CID
   sudo ufw allow 8000/tcp

4) Manage: sudo docker restart $CID | docker logs $CID | docker stop $CID
   docker update --restart=always $CID   # to survive reboots

Paste me the RESULT section if anything looks off.
DONE
else
  echo "not fully up - paste me everything above."
fi
