# legacy

Первые скрипты настройки VPS. **В текущей схеме не используются** и оставлены для истории. Актуальная установка — [`isp-vpn/`](../isp-vpn/README.md).

| Файл | Что делал |
| --- | --- |
| `server.ps1` | Добавлял SSH-алиас в `~/.ssh/config`, копировал `server_bootstrap.sh` на VPS и запускал его |
| `server_bootstrap.sh` | apt upgrade, fail2ban, UFW, Node.js, Claude Code, Docker, рабочий стол XFCE + noVNC |
| `marzban_vpn.sh` | Черновая установка Marzban с VLESS + REALITY и **прямым** выходом в интернет с IP датацентра |

## server.ps1 и server_bootstrap.sh

Запуск: `.\server.ps1 -ServerHost vpn.example.com -SshUser ubuntu`.

Известные проблемы:

- ключ NodeSource и установщик Docker скачиваются с неверных адресов (`https://nodesource.com`, `https://docker.com` вместо `https://deb.nodesource.com/...` и `https://get.docker.com`) — с `set -o pipefail` скрипт обрывается на шаге Node.js;
- noVNC запускается с `x11vnc -nopw` от root — VNC без пароля;
- UFW конфликтует с firewall `isp-vpn` (тот выключает UFW при установке).

## marzban_vpn.sh

Первая рабочая версия VPN, до ISP-прокси. Запуск: `sudo bash marzban_vpn.sh`; скрипт можно перезапускать — он продолжает с места остановки.

1. Ставит Marzban официальным установщиком [Marzban-scripts](https://github.com/Gozargah/Marzban-scripts) в `/opt/marzban` (Docker, SQLite, сеть хоста) и ждёт панель на `:8000`.
2. Привязывает панель к `127.0.0.1` — открывать через SSH-туннель `ssh -L 8000:127.0.0.1:8000 USER@SERVER`.
3. Пишет конфиг Xray: VLESS + REALITY на 443 (или 2053, если 443 занят), SNI `www.microsoft.com`, target `1.1.1.1:443`. Ключи REALITY при перезапуске сохраняются.
4. Находит или создаёт администратора панели и VPN-пользователя с `xtls-rprx-vision`, печатает ссылку `vless://` и сохраняет реквизиты в `/root/marzban-setup-*/credentials.txt`.

Именно эту установку (`/opt/marzban`, контейнер `marzban-marzban-1`) позже перенёс `isp-vpn`: база, пользователи и ключи REALITY сохранились. Старый каталог и контейнер убирает [`ops/server-maintenance.sh`](../ops/server-maintenance.sh).

Чем отличается от `isp-vpn` и почему заменён:

- исходящий трафик идёт напрямую (`freedom`) с IP датацентра — нет ISP-прокси и kill switch;
- SNI `www.microsoft.com` не совпадает с target `1.1.1.1:443`: при активной проверке видно чужой сертификат;
- установщик Marzban качается из ветки `master` без фиксации версии, образ — `gozargah/marzban:latest`;
- сначала пробует вход `admin/admin`, пароль администратора лежит в `credentials.txt` открытым текстом;
- у контейнера нет политики перезапуска — после перезагрузки VPS VPN сам не поднимается (`docker update --restart=always`);
- подписки по HTTPS нет: панель доступна только через туннель, для телефонов предлагается открыть `:8000` по HTTP.
