# Рабочее окружение на VPS

## Как открыть Firefox

На подключённом к tailnet ПК откройте в обычном браузере HTTPS-имя сервера из Tailscale Serve и сохраните его в закладки. Для ежедневной работы достаточно Tailscale. SSH нужен при первом получении пароля.

На новой установке логин задаёт `BROWSER_USER` в .env (по умолчанию `agent`). Пароль хранится в `~/.local/share/mogsvpn-workspace/firefox/browser-password`, либо в `$WORKSPACE_DATA/firefox/browser-password` при собственном пути. На ранее развёрнутом сервере с каталогом ~/vps-firefox используйте команды ниже в своей SSH-сессии:

```bash
cut -d: -f1 ~/vps-firefox/profile/webauth-htpasswd
cat ~/vps-firefox/browser-password
```

Получить ссылку на конкретном VPS можно командой:

```bash
sudo /usr/local/lib/workspace-ts/tailscale --socket=/run/workspace-ts/t.sock serve status
```

## Новый сервер Ubuntu

Сначала установите шлюз по [инструкции ISP VPN](../isp-vpn/README.md). В каталоге agent-workspace скопируйте .env.example в .env, укажите UID и GID обычного пользователя, часовой пояс Firefox и пути для данных. От этого пользователя запустите:

```bash
bash setup-vps.sh
sudo bash install-system-tailscale.sh
sudo bash publish-system-workspace.sh "$HOME/.local/share/mogsvpn-workspace/firefox/run/web.sock" "$(docker inspect --format '{{.Name}}' "$(docker compose ps -q syncthing)" | cut -c2-)"
```

При переопределении WORKSPACE_DATA укажите фактический путь сокета. В Machines авторизуйте новый узел. Для HTTPS включите сертификаты tailnet. Адрес браузера показывает Serve.

## Новый Windows-ПК

В PowerShell из каталога agent-workspace выполните `.\setup-windows.ps1 -InstallTailscale`. Установщик размещает Syncthing в `C:\CLAUDE-VPS\.setup\syncthing`, создаёт задачу **AgentWork Syncthing** при входе и исключает .setup из синхронизации. Официальный клиент Tailscale работает как системная служба. Войдите в тот же tailnet.

Для Throne используйте TUN с IPv6, строгую маршрутизацию и Kill Switch. В профиле маршрутизации задайте DIRECT с двумя условиями одновременно — процесс tailscaled.exe и UDP. Остальной трафик обслуживает выбранный профиль. В проверенной версии Throne в extra_core_paths указан установленный C:/Program Files/Tailscale/tailscaled.exe. Перед переносом на другую версию проверьте действующее исключение и контрольный прямой ping. Второй экземпляр демона для этого не требуется.

Получите полное DNS-имя и адреса VPS через `tailscale status --json`. Откройте https:// с полным именем узла. Если DNS текущего VPN его не разрешает, добавьте в Windows hosts одну запись «Tailscale IPv6 VPS, пробел, полное имя». Сохраните вкладку в закладки. Пароль Firefox на новой установке лежит в WORKSPACE_DATA/firefox/browser-password.

## Разрешения устройств

Этот этап опционален. При общем разрешении доверенные компьютеры в одном tailnet могут инициировать соединения друг с другом и с опубликованными сервисами VPS. На каждом устройстве доступность зависит также от слушающих сервисов, локального firewall и авторизации приложений. Для нового ПК войдите в тот же tailnet. Для файлов дополнительно выполните сопряжение Syncthing и выдайте доступ к папке.

Если требуется защитить только VPS, оставьте общение между другими ПК и перечислите доверенные компьютеры для двух входов VPS: HTTPS Firefox (TCP 443) и Syncthing (TCP 22000). При этом каждый новый ПК сможет общаться с другими ПК сразу, а доступ к VPS получит после добавления в правило. Политика действует внутри tailnet; маршрутом обычного интернета управляет выбранный VPN.

На доверенном ПК выполните `.\workspace-policy.ps1`. Скрипт читает идентичность официального клиента и формирует JSON для существующей политики с общим доступом между устройствами. В Access controls замените общее межузловое разрешение двумя сформированными grants и добавьте ipsets. Сохраните прочие разделы и проверьте пересекающиеся ACL, grants, маршруты подсетей и exit nodes. Для дополнительного ПК включите его адреса в узкое правило только если ему действительно нужен доступ. При повторной регистрации узла проверьте оба семейства адресов.

## Сопряжение Syncthing

Для первой настройки откройте панель Windows [127.0.0.1:8384](http://127.0.0.1:8384/) и панель VPS через временный SSH-туннель. Замените `ubuntu`, `vps.example.com`, порт `22` и путь сокета на свои значения:

```powershell
ssh -N -o ExitOnForwardFailure=yes -p 22 -L 127.0.0.1:18384:/home/ubuntu/.local/share/mogsvpn-workspace/syncthing/gui.sock ubuntu@vps.example.com
```

1. Откройте панель VPS [localhost:18384](http://localhost:18384/). На каждой стороне в **Actions → Show ID** получите идентификатор устройства и добавьте его на другой стороне через **Add Remote Device**.
2. На Windows в настройках устройства VPS укажите **Addresses** вида `tcp://[Tailscale-IPv6-VPS]:22000` с адресом системного узла. Windows инициирует подключение к VPS. Веб-панели Syncthing используются для управления, обмен файлами идёт через Tailscale.
3. В панели VPS создайте папку **Claude Work** с ID `claude-work` и путём `/projects`. В **Sharing** выберите нужный Windows-компьютер. На Windows примите общую папку с путём `C:\CLAUDE-VPS`.
4. На обеих сторонах выберите **Send & Receive** и **Simple File Versioning** с хранением 10 предыдущих версий. На Windows задайте каталог версий `C:\CLAUDE-VPS\.stversions`. Поле пароля шифрования папки оставьте пустым для этих доверенных устройств: соединение Syncthing уже зашифровано.
5. Проверьте TCP-соединение на адрес Tailscale VPS в панели Windows. Создайте тестовый файл в новой подпапке на Windows и измените его на VPS. Обновлённое содержимое должно вернуться на Windows.

Для второго ПК добавьте идентификатор этого ПК на VPS, откройте ему доступ к той же папке `claude-work` и укажите тот же Tailscale-адрес VPS в его настройках. Двусторонний режим передаёт и правки, и удаления. Прежние версии доступны через **Versions**.

## Проверка и эксплуатация

Проверьте `tailscale ping vps-workspace`, HTTPS-вход и внешний IP из самого Firefox. В Syncthing проверьте активный адрес подключения и содержимое двух отдельных файлов. Для статуса используйте `docker compose ps` и `systemctl status workspace-tailscaled workspace-firefox.socket workspace-sync.socket`. Для действующей старой раскладки контейнеры называются vps-firefox и agent-syncthing, сокет Firefox находится в ~/vps-firefox/run/web.sock. Профили и ключи Syncthing храните вне репозитория.

[Схема трафика](../TRAFFIC.md) · [Системная служба и откат](system-tailscale.md)
