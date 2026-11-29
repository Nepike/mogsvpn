#!/usr/bin/env bash
# One-off maintenance of an installed isp-vpn server.
#
# Run it yourself over SSH, preferably NOT through this VPN and inside tmux:
#     tmux new -s maint
#     sudo bash ~/server-maintenance.sh
# The new bundle (isp-vpn-bundle.tar.gz) must lie next to this script.
#
#   1. UDP test of the ISP proxy (changes nothing; enable later with: isp-vpn udp enable)
#   2. Turn off and remove the desktop: XFCE, VNC/noVNC, lightdm, CUPS, avahi
#   3. Clean up leftovers: old Marzban install, test scripts, plaintext proxy.txt
#   4. apt upgrade
#   5. isp-vpn upgrade: Xray core, nginx logs to journald, monitoring units
#   6. Telegram alerts
#   7. Final checks
#
# Every destructive step shows what it will do and asks first. Re-running is safe.
set -uo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Запустите через sudo: sudo bash $0" >&2
    exit 1
fi

HERE=$(cd -- "$(dirname -- "$0")" && pwd)
OWNER=${SUDO_USER:-root}
OWNER_HOME=$(getent passwd "$OWNER" | cut -d: -f6)
BUNDLE_DIR="$HERE/isp-vpn"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
LOG=/var/log/isp-vpn-maintenance.log
FAILED=0
touch "$LOG" && chmod 600 "$LOG"
exec > >(tee -a "$LOG") 2>&1

say()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[!] %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m[ok] %s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m[x] %s\033[0m\n' "$*"; exit 1; }
ask()  { local answer; read -r -p "$1 [y/N] " answer; [[ $answer =~ ^[yYдД] ]]; }
installed() { [[ $(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null) == installed ]]; }

in_multiplexer() {
    local pid=$$ comm
    while [[ $pid -gt 1 ]]; do
        comm=$(ps -o comm= -p "$pid" 2>/dev/null) || return 1
        [[ $comm == tmux* || $comm == screen* ]] && return 0
        pid=$(ps -o ppid= -p "$pid" | tr -d ' ')
    done
    return 1
}

wait_marzban() {
    local code
    for _ in $(seq 1 60); do
        code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/api/admin || true)
        [[ $code == 401 ]] && return 0
        sleep 2
    done
    return 1
}

# Packages that must survive any purge/autoremove below.
PROTECTED='^(python3|python3-minimal|openssh-server|openssh-client|nginx|nginx-common|certbot|python3-certbot|nftables|fail2ban|curl|openssl|iproute2|ca-certificates|docker-ce|docker-ce-cli|containerd\.io|docker-compose-plugin|docker\.io|docker-compose-v2|systemd|systemd-resolved|netplan\.io|network-manager|tmux|sudo|cloud-init)$'

removal_plan() {   # apt-get -s output -> package names to be removed
    awk '/^(Remv|Purg) /{print $2}' | sort -u
}

# --------------------------------------------------------------------------------
say "0. Проверки"
if [[ -f $HERE/isp-vpn-bundle.tar.gz ]]; then
    (cd "$HERE" && { [[ ! -f isp-vpn-bundle.tar.gz.sha256 ]] || sha256sum -c --quiet isp-vpn-bundle.tar.gz.sha256; } \
        && tar -xzf isp-vpn-bundle.tar.gz) || die "Архив повреждён или не распаковался"
    rm -rf "$BUNDLE_DIR/__pycache__"
    chown -R "$OWNER:" "$BUNDLE_DIR" 2>/dev/null || true
fi
grep -q '^XRAY_VERSION' "$BUNDLE_DIR/isp_vpn.py" 2>/dev/null \
    || die "Нет нового пакета в $BUNDLE_DIR: загрузите isp-vpn-bundle.tar.gz рядом со скриптом"
XRAY_VERSION=$(sed -n 's/^XRAY_VERSION = "\(.*\)"/\1/p' "$BUNDLE_DIR/isp_vpn.py")
command -v isp-vpn >/dev/null || die "isp-vpn не установлен на этом сервере"
# Read state directly: `cmd | grep -q` under pipefail fails when grep closes the pipe early.
STATUS=$(python3 -c 'import json; print(json.load(open("/var/lib/isp-vpn/transaction.json")).get("status", ""))' 2>/dev/null)
[[ $STATUS == committed ]] || die "Установка isp-vpn не подтверждена (статус: ${STATUS:-нет данных}; см. sudo isp-vpn status)"
EXIT_IP=$(python3 -c 'import json; print(json.load(open("/etc/isp-vpn/runtime.json"))["expected_exit"])')
SSH_PEERS=$(ss -Htn state established '( sport = :22 or sport = :2222 )' | awk '{print $4}')
if grep -q "^${EXIT_IP//./\\.}:" <<<"$SSH_PEERS"; then
    warn "Есть SSH-сессия через этот же VPN (с IP выхода ISP $EXIT_IP)."
    warn "Она оборвётся при перезапуске Docker/Marzban. Лучше подключиться напрямую."
    ask "Продолжить всё равно?" || exit 1
fi
if ! in_multiplexer; then
    warn "Скрипт запущен не в tmux/screen: при обрыве SSH обновление прервётся на середине."
    ask "Продолжить без tmux?" || { echo "Запустите: tmux new -s maint, затем снова sudo bash $0"; exit 1; }
fi
ok "Пакет с Xray $XRAY_VERSION, установка подтверждена. Журнал: $LOG"

# --------------------------------------------------------------------------------
say "1/7. Проверка UDP через ISP-прокси (ничего не меняет)"
if python3 "$BUNDLE_DIR/isp_vpn.py" udp test; then
    ok "ISP-прокси пропускает UDP — после шага 5 его можно включить: sudo isp-vpn udp enable"
else
    warn "UDP через ISP-прокси не работает (подробности выше) — оставляем выключенным"
fi

# --------------------------------------------------------------------------------
say "2/7. Рабочий стол, VNC, CUPS, avahi"
DESKTOP_UNITS=(vnc-desktop.service x11vnc.service novnc.service vnc.target lightdm.service
               cups.service cups.socket cups.path cups-browsed.service
               avahi-daemon.service avahi-daemon.socket colord.service ModemManager.service)
CUSTOM_UNITS=(vnc-desktop.service x11vnc.service novnc.service vnc.target)
mapfile -t DESKTOP_PKGS < <(dpkg-query -W -f='${binary:Package} ${db:Status-Status}\n' \
    'xfce4*' 'lightdm*' 'light-locker' 'x11vnc' 'novnc' 'python3-novnc' 'websockify' 'python3-websockify' \
    'xvfb' 'xorg' 'dbus-x11' 'cups*' 'avahi-daemon' 'network-manager-gnome' 'network-manager-pptp*' 2>/dev/null \
    | awk '$2 == "installed" {print $1}')
echo "Будут остановлены и отключены службы: ${DESKTOP_UNITS[*]}"
echo "Загрузка по умолчанию: multi-user.target (без графики)."
if ask "Отключить рабочий стол?"; then
    for unit in "${DESKTOP_UNITS[@]}"; do
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
    done
    systemctl mask ModemManager.service >/dev/null 2>&1 || true
    systemctl set-default multi-user.target
    for unit in "${CUSTOM_UNITS[@]}"; do rm -f "/etc/systemd/system/$unit"; done
    rm -f /etc/x11vnc.pass
    systemctl daemon-reload
    systemctl reset-failed >/dev/null 2>&1 || true
    ok "Рабочий стол остановлен и не запустится после перезагрузки"

    if [[ ${#DESKTOP_PKGS[@]} -gt 0 ]]; then
        for pkg in python3 network-manager tmux nginx-common; do
            installed "$pkg" && apt-mark manual "$pkg" >/dev/null
        done
        PLAN=$(apt-get -s purge "${DESKTOP_PKGS[@]}" 2>/dev/null | removal_plan)
        if grep -Eq "$PROTECTED" <<<"$PLAN"; then
            warn "apt хочет удалить нужные пакеты, пакеты НЕ удаляю:"; grep -E "$PROTECTED" <<<"$PLAN"
        else
            echo "Будут удалены пакеты ($(wc -l <<<"$PLAN")):"; tr '\n' ' ' <<<"$PLAN"; echo
            if ask "Удалить их (apt purge)?"; then
                DEBIAN_FRONTEND=noninteractive apt-get purge -y "${DESKTOP_PKGS[@]}" && ok "Пакеты удалены"
                PLAN=$(apt-get -s autoremove --purge 2>/dev/null | removal_plan)
                if [[ -z $PLAN ]]; then
                    ok "Лишних зависимостей нет"
                elif grep -Eq "$PROTECTED" <<<"$PLAN"; then
                    warn "autoremove затрагивает нужные пакеты, пропускаю:"; grep -E "$PROTECTED" <<<"$PLAN"
                else
                    echo "Ставшие ненужными зависимости ($(wc -l <<<"$PLAN")):"; tr '\n' ' ' <<<"$PLAN"; echo
                    ask "Удалить их (apt autoremove --purge)?" \
                        && DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y && ok "Зависимости удалены"
                fi
            fi
        fi
    fi
fi

# --------------------------------------------------------------------------------
say "3/7. Уборка"
CLEAN=()
OLD_CONTAINER=$(docker ps -a --filter name=^marzban-marzban-1$ --filter status=exited -q 2>/dev/null || true)
[[ -n $OLD_CONTAINER ]] && CLEAN+=("контейнер marzban-marzban-1 (старая установка, остановлен)")
[[ -d /opt/marzban ]] && CLEAN+=("/opt/marzban -> архив в /var/backups/isp-vpn/legacy-opt-marzban-$STAMP.tar.gz")
SECRET_FILES=() OTHER_FILES=()
for name in proxy.txt isp-vpn-diagnostic.txt; do
    [[ -f $OWNER_HOME/$name ]] && SECRET_FILES+=("$OWNER_HOME/$name")
done
for name in diagnose-isp-vpn.py try-legacy-sni.py ssh-port-test.py ssh-port-permanent.py marzban_vpn.sh novnc_fix.sh; do
    [[ -f $OWNER_HOME/$name ]] && OTHER_FILES+=("$OWNER_HOME/$name")
done
[[ -f /usr/local/lib/isp-vpn/ssh-port-test.py ]] && OTHER_FILES+=(/usr/local/lib/isp-vpn/ssh-port-test.py)
for path in "${SECRET_FILES[@]}"; do CLEAN+=("$path (затереть: содержит секреты)"); done
for path in "${OTHER_FILES[@]}"; do CLEAN+=("$path"); done
if [[ ${#CLEAN[@]} -eq 0 ]]; then
    ok "Убирать нечего"
else
    printf '  - %s\n' "${CLEAN[@]}"
    echo "Реквизиты ISP в ~/proxy.txt больше не нужны: рабочие лежат в /etc/isp-vpn."
    if ask "Удалить перечисленное?"; then
        [[ -n $OLD_CONTAINER ]] && docker rm "$OLD_CONTAINER" >/dev/null && ok "Старый контейнер удалён"
        if [[ -d /opt/marzban ]]; then
            install -d -m 700 /var/backups/isp-vpn
            tar -czf "/var/backups/isp-vpn/legacy-opt-marzban-$STAMP.tar.gz" -C /opt marzban \
                && chmod 600 "/var/backups/isp-vpn/legacy-opt-marzban-$STAMP.tar.gz" \
                && rm -rf /opt/marzban && ok "/opt/marzban заархивирован и удалён"
        fi
        [[ ${#SECRET_FILES[@]} -gt 0 ]] && shred -u "${SECRET_FILES[@]}" && ok "Файлы с секретами затёрты"
        [[ ${#OTHER_FILES[@]} -gt 0 ]] && rm -f "${OTHER_FILES[@]}" && ok "Тестовые скрипты удалены"
    fi
fi

# --------------------------------------------------------------------------------
say "4/7. Обновление пакетов Ubuntu"
echo "Docker может обновиться и перезапуститься: VPN-клиенты переподключатся через несколько секунд."
if ask "Выполнить apt update и apt upgrade?"; then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
    if apt-get update && apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
            --with-new-pkgs upgrade; then
        ok "Пакеты обновлены"
    else
        warn "apt upgrade завершился с ошибкой (см. выше)"
        FAILED=1
    fi
fi

# --------------------------------------------------------------------------------
say "5/7. Обновление isp-vpn: ядро Xray, логи nginx в journald, мониторинг"
echo "Marzban и HTTPS-фронтенд перезапустятся (перерыв VPN — несколько секунд)."
echo "При любой ошибке прежняя конфигурация восстанавливается автоматически."
echo
echo "Новое ядро Xray $XRAY_VERSION не принимает клиентов со старым ядром (Xray до 25.5)."
echo "Throne/Hiddify/v2rayNG/Happ, обновлённые в 2025-2026 годах, работают. Обновите приложения на всех устройствах."
echo "Если какое-то устройство потом не подключится: sudo isp-vpn upgrade --xray bundled"
XRAY_MODE=bundled
ask "Перейти на Xray $XRAY_VERSION? (нет — оставить встроенное в Marzban ядро 24.12)" && XRAY_MODE=pinned
if ask "Обновить isp-vpn (ядро: $XRAY_MODE)?"; then
    wait_marzban || warn "Marzban не отвечает на 127.0.0.1:8000 — обновление, скорее всего, не пройдёт"
    if python3 "$BUNDLE_DIR/isp_vpn.py" upgrade --xray "$XRAY_MODE"; then
        ok "isp-vpn обновлён"
    else
        warn "Обновление не прошло; прежняя конфигурация восстановлена"
        FAILED=1
    fi
fi

# --------------------------------------------------------------------------------
say "6/7. Уведомления в Telegram"
if [[ -f /etc/isp-vpn/telegram.json ]]; then
    ok "Уже настроены (проверить: sudo isp-vpn notify test)"
elif [[ ! -f /etc/systemd/system/isp-vpn-monitor.timer ]]; then
    warn "Мониторинг появится после успешного шага 5"
else
    echo "Создайте бота: в Telegram откройте @BotFather -> /newbot -> скопируйте токен."
    echo "Затем скрипт попросит написать боту любое сообщение, чтобы узнать ваш chat id."
    if ask "Настроить сейчас?"; then
        isp-vpn notify setup || warn "Настройка не завершилась; повторить: sudo isp-vpn notify setup"
    fi
fi

# --------------------------------------------------------------------------------
say "7/7. Итоговая проверка"
isp-vpn check || FAILED=1
isp-vpn monitor --print || true
echo
for unit in isp-vpn-guard isp-vpn-egress isp-vpn-web isp-vpn-marzban isp-vpn-renew.timer isp-vpn-monitor.timer \
            ssh ssh-extra fail2ban docker; do
    printf '  %-24s %s / %s\n' "$unit" "$(systemctl is-enabled "$unit" 2>/dev/null)" "$(systemctl is-active "$unit" 2>/dev/null)"
done
echo
free -h | head -2
if [[ -f /var/run/reboot-required ]]; then
    warn "Обновления требуют перезагрузки: sudo reboot (VPN и SSH вернутся через 1-2 минуты)"
fi
if [[ $FAILED -eq 0 ]]; then
    ok "Готово. Журнал: $LOG"
else
    warn "Были ошибки — пришлите вывод выше или $LOG"
fi
