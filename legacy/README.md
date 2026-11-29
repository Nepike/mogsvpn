# legacy

Первые скрипты начальной настройки VPS. **В текущей схеме не используются** и оставлены для истории.

| Файл | Что делал |
| --- | --- |
| `server.ps1` | Добавлял SSH-алиас в `~/.ssh/config`, копировал `server_bootstrap.sh` на VPS и запускал его |
| `server_bootstrap.sh` | apt upgrade, fail2ban, UFW, Node.js, Claude Code, Docker, рабочий стол XFCE + noVNC |

Известные проблемы, если решите их использовать:

- ключ NodeSource и установщик Docker скачиваются с неверных адресов (`https://nodesource.com`, `https://docker.com` вместо `https://deb.nodesource.com/...` и `https://get.docker.com`) — с `set -o pipefail` скрипт обрывается на шаге Node.js;
- noVNC запускается с `x11vnc -nopw` от root — VNC без пароля;
- UFW конфликтует с firewall `isp-vpn` (тот выключает UFW при установке).

Запуск: `.\server.ps1 -ServerHost vpn.example.com -SshUser ubuntu`.
