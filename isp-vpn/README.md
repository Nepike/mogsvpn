# isp-vpn: руководство по серверу

Установщик и команда `isp-vpn` для Ubuntu 24.04 LTS (amd64/arm64). Ставит Marzban, Xray, sing-box, Nginx, сертификат Let's Encrypt и постоянные правила nftables. Всё управление — через `sudo isp-vpn …`.

В примерах `vpn.example.com` — ваш домен, `ubuntu@vpn.example.com` — SSH-доступ к VPS. С компьютера архив и файлы удобнее загружать через [`deploy.py`](../deploy.py) (настройки — в `.env`, см. корневой README).

## Как устроено

```text
Клиент ─VLESS+REALITY, TCP/443─▶ Xray (Marzban) ─▶ sing-box ─SOCKS5─▶ ISP-прокси ─▶ Интернет
   UDP клиента (если включён) ─▶ Xray ─▶ sing-box ─SOCKS5 UDP─▶ UDP-ретранслятор ISP ─▶ Интернет
Программы VPS ─прозрачное перенаправление TCP─▶ sing-box ─▶ ISP
DNS ─▶ DNS-over-HTTPS через ISP
Браузер / подписка ─HTTPS vpn.example.com:443─▶ Xray (fallback) ─▶ Nginx ─▶ Marzban
Уведомления ─HTTPS─▶ Telegram Bot API (единственный прямой выход)
```

- В подписке один профиль `Personal ISP VPN`: адрес — публичный IPv4 VPS, SNI REALITY — `www.microsoft.com` (константа `REALITY_SNI`). Домен нужен для панели, HTTPS и подписок; Xray принимает оба имени и отдаёт обычный HTTPS локальному Nginx на `127.0.0.1:8443`.
- **Kill switch.** Наружу по TCP может ходить только пользователь шлюза `isp-egress` и только на IP:порт ISP-прокси. Остальной TCP и DNS перенаправляются в шлюз. Если ISP недоступен, выхода нет. Правила действуют при остановленном sing-box и после перезагрузки; сетевые службы стартуют только после защиты.
- **Единственное исключение** — пользователь `isp-notify`: HTTPS (TCP/443) на подсети Telegram, чтобы оповещение дошло именно тогда, когда ISP лежит. Появляется только после `isp-vpn notify setup`.
- TCP и DNS работают всегда. UDP клиентов (звонки, игры) включается отдельно, если ISP-прокси его поддерживает (раздел «UDP»). Прямой IPv6 заблокирован, ping не работает.
- Подписка не задаёт правила маршрутизации клиента — для всего устройства включайте в клиенте TUN/VPN.
- **Маскировка — компромисс.** SNI `www.microsoft.com` выбран потому, что на практике проходил фильтрацию в домашней сети, а target REALITY — свой Nginx, чтобы панель жила на том же порту 443. Активная проверка IP:443 с этим SNI увидит сертификат вашего домена, а не Microsoft, и Xray предупреждает о популярном SNI в журнале. Если адрес начнут блокировать, начинать стоит отсюда: отдельный адрес/порт для панели и target, совпадающий с SNI.

## Шпаргалка

| Задача | Команда |
| --- | --- |
| Состояние и проверка | `sudo isp-vpn status`, `sudo isp-vpn check`, `sudo isp-vpn monitor --print` |
| Реквизиты панели и подписка | `sudo isp-vpn credentials` |
| Пользователи | `sudo isp-vpn user add/show/disable/enable/revoke ИМЯ` |
| Пароль администратора | `sudo isp-vpn admin set` |
| Сменить ISP-прокси / вернуть | `sudo isp-vpn proxy set --file ФАЙЛ`, `sudo isp-vpn proxy undo` |
| UDP | `sudo isp-vpn udp test/status/enable/disable` |
| Telegram | `sudo isp-vpn notify setup/test/disable` |
| Обновить релиз | `sudo python3 ~/isp-vpn/isp_vpn.py upgrade` |

## Требования

- Чистая Ubuntu 24.04 с systemd, Python 3 и SSH, публичный IPv4.
- A-запись домена на VPS без CDN, **без** AAAA-записи.
- Открытые в firewall датацентра TCP 80, 443 и порт SSH.
- ISP-прокси SOCKS5 с логином и паролем; файл `proxy.txt` с одной строкой:

  ```text
  LOGIN:PASSWORD@PUBLIC_IPV4:PORT
  ```

## Установка

С компьютера (из корня репозитория):

```powershell
python deploy.py proxy.txt
```

На сервере:

```bash
sha256sum -c isp-vpn-bundle.tar.gz.sha256 && tar -xzf isp-vpn-bundle.tar.gz
chmod 600 ~/proxy.txt
sudo --preserve-env=SSH_CONNECTION bash ~/isp-vpn/install.sh --proxy-file ~/proxy.txt --domain vpn.example.com
```

Дополнительно: `--admin-user myadmin`, `--vpn-user personal`, `--email me@example.com`, `--rollback-minutes 45`, `--ssh-port 2222`.

Что происходит: сначала проверяются ISP-прокси и DNS домена, затем ставятся пакеты (через ISP), sing-box и Xray фиксированных версий с проверкой SHA256 официальных релизов, защита, службы, сертификат. В конце — проверки HTTPS, подписки, VLESS и kill switch. Прежний Marzban (если был) мигрирует с сохранением базы и ключей.

После успешной установки откройте **вторую SSH-сессию** и подтвердите:

```bash
sudo --preserve-env=SSH_CONNECTION isp-vpn commit
sudo isp-vpn credentials
shred -u ~/proxy.txt     # реквизиты уже сохранены в /etc/isp-vpn
```

Без `commit` через 30 минут (по умолчанию) таймер откатит установку: вернёт прежнюю базу и контейнер, а запрет прямого выхода оставит. Остаток времени — `systemctl list-timers isp-vpn-rollback.timer`. До подтверждения не перезагружайтесь: временный таймер reboot не переживает.

## Обновление установленного сервера

```powershell
python deploy.py
```

```bash
sha256sum -c isp-vpn-bundle.tar.gz.sha256 && tar -xzf isp-vpn-bundle.tar.gz
sudo python3 ~/isp-vpn/isp_vpn.py upgrade
```

`upgrade` сохраняет базу, пользователей, UUID, ключи REALITY, пароль администратора и URL подписок. Он:

- скачивает и проверяет зафиксированную версию Xray (`XRAY_VERSION`) и подключает её в Marzban вместо ядра из образа;
- перерисовывает конфиги Xray, Nginx, Compose, systemd-юниты и правила firewall из текущего релиза;
- сводит Host Settings к одному профилю с SNI `www.microsoft.com`;
- перезапускает Nginx и Marzban и проверяет вход, подписку и VLESS «из конца в конец».

Прежние файлы сохраняются в `/var/lib/isp-vpn/before-upgrade-*`; при любой ошибке они возвращаются автоматически. VPN-соединения прерываются на несколько секунд. После обновления обновите подписку в клиенте.

### Ядро Xray и совместимость клиентов

Образ Marzban 0.8.4 (последний релиз проекта, январь 2025) содержит Xray 24.12.31. Релиз фиксирует более новое ядро `XRAY_VERSION` в `/usr/local/lib/isp-vpn/xray-<версия>/` и подключает его в контейнер только для чтения. Перед ядром стоит маленькая обёртка: Marzban разбирает вывод `xray x25519` в старом формате, а Xray 25+ печатает его иначе.

С Xray 25.5 протокол REALITY изменился: **сервер на новом ядре не принимает клиентов со старым ядром** (Xray до 25.5). Throne, Hiddify, v2rayNG, Happ и другие клиенты, обновлённые в 2025–2026 годах, работают: тесты проверяют клиентов Xray 26 и sing-box 1.14. Перед переходом обновите приложения на всех устройствах. Если какое-то устройство перестало подключаться, вернуть ядро из образа можно одной командой:

```bash
sudo isp-vpn upgrade --xray bundled   # снова на новое: sudo isp-vpn upgrade
```

При старте нового ядра в журнале бывают безобидные строки: предупреждение Xray о `www.microsoft.com` и записи nginx `unexpected ccs message` — это Xray проверяет локальный target.

## Панель и подписки

Панель: `https://vpn.example.com/dashboard/`. Логин, пароль и персональная подписка:

```bash
sudo isp-vpn credentials
```

При установке создаются администратор `ispadmin` (пароль генерируется) и VPN-пользователь `personal_isp`. Значение `subscription` импортируйте в Hiddify, Throne или другой совместимый клиент, выберите `Personal ISP VPN` и включите TUN/VPN. Рекомендуемый интервал обновления подписки — 6 часов.

URL подписки содержит персональный токен: кто его получил, тот пользуется VPN этого пользователя. Все пользователи выходят через один ISP — лимиты и ограничения провайдера общие.

## Пользователи

Для каждого человека — отдельный пользователь. В панели: создать пользователя, включить VLESS с inbound `vless`, при необходимости задать срок и лимит, скопировать Subscription URL. Доступ к админке для подписки не нужен. То же по SSH:

```bash
sudo isp-vpn user add alice                  # без срока и лимита
sudo isp-vpn user add bob --days 30 --gb 100 # 30 дней от создания, 100 ГиБ
sudo isp-vpn user show alice
sudo isp-vpn user disable alice              # запись остаётся в базе
sudo isp-vpn user enable alice
sudo isp-vpn user revoke alice               # ссылка утекла: новый токен и UUID
```

Удаляются пользователи в панели. Если вы удалили или заменили пользователя, чья ссылка используется в `credentials` и проверках, выберите другого (имя с учётом регистра):

```bash
sudo isp-vpn user select alice
sudo isp-vpn check
```

## Администратор

```bash
sudo isp-vpn admin set                       # только пароль
sudo isp-vpn admin set --username newadmin   # логин и пароль
```

Пароль (от 12 символов) запрашивается дважды без отображения и не попадает в историю shell. Команда работает напрямую с базой Marzban, поэтому подходит и для сброса забытого пароля. Остальные команды берут пароль из `/var/lib/isp-vpn/access.json`: если сменить его только в панели, выполните `admin set`, чтобы восстановить согласованность.

## Замена ISP-прокси

```bash
sudo install -m 600 /dev/null /root/new-proxy.txt
sudo nano /root/new-proxy.txt                # LOGIN:PASSWORD@PUBLIC_IPV4:PORT
sudo isp-vpn proxy set --file /root/new-proxy.txt
sudo isp-vpn check
sudo shred -u /root/new-proxy.txt
```

Новый прокси проверяется до переключения (временно разрешается только соединение UID шлюза к новому адресу), затем согласованно меняются sing-box и firewall и проверяется внешний IP. При ошибке возвращается прежний ISP. Подписки и UUID не меняются. Вернуть предыдущие реквизиты: `sudo isp-vpn proxy undo`. После внезапного прерывания смены сначала выполните `proxy undo`. Не правьте sing-box и nftables по отдельности.

## Мониторинг и уведомления в Telegram

1. В Telegram откройте [@BotFather](https://t.me/BotFather), выполните `/newbot` и скопируйте токен.
2. На сервере:

   ```bash
   sudo isp-vpn notify setup
   ```

   Команда спросит токен (ввод скрыт), попросит написать боту любое сообщение, чтобы узнать ваш chat id, и пришлёт тестовое сообщение.

Таймер `isp-vpn-monitor.timer` раз в 2 минуты проверяет:

| Проверка | Что считается сбоем |
| --- | --- |
| Службы `isp-vpn-*`, `docker`, `fail2ban`, `ssh-extra` | служба не активна |
| Firewall | таблицы `isp_vpn_guard` / `isp_vpn_redirect` не загружены |
| Выход через ISP | нет ответа или внешний IP не совпадает с IP ISP (прямой путь и локальный SOCKS) |
| Панель и подписка | `/dashboard/` или ссылка подписки отвечают не 200 |
| Сертификат | истекает меньше чем через 14 дней |
| Диск | занято больше 90 % |
| UDP (если включён) | STUN через шлюз не получает ответа |

Оповещение приходит, если проверка не прошла **два раза подряд** (≈4 минуты), напоминание — каждые 6 часов, пока сбой не устранён, плюс сообщения о восстановлении и о перезагрузке сервера. Недоставленные сообщения отправляются при следующей проверке.

```bash
sudo isp-vpn monitor --print   # текущее состояние проверок, ничего не отправляет
sudo isp-vpn notify test       # тестовое сообщение
sudo isp-vpn notify disable    # выключить и убрать исключение firewall
```

Токен хранится в `/etc/isp-vpn/telegram.json` (только root). Сообщения в Telegram уходят напрямую с IP VPS, а не через ISP — иначе о падении ISP сообщить было бы невозможно. Проверка выхода расходует через ISP около 10 МБ в день. Если VPS выключился целиком, сам он ничего прислать не может — об этом скажет только внешний мониторинг.

## UDP

После установки UDP клиентов выключен (DNS работает всегда). Включается он, только если ISP-прокси умеет SOCKS5 UDP ASSOCIATE.

```bash
sudo isp-vpn udp test       # проверить прокси, ничего не меняя
sudo isp-vpn udp enable     # включить (проверка прокси, затем переключение с проверкой)
sudo isp-vpn udp status     # состояние и текущий внешний UDP-адрес
sudo isp-vpn udp disable    # выключить
```

`udp test` открывает UDP-ассоциацию от имени шлюза, временно разрешает UDP только к адресу ретранслятора, отправляет DNS-запрос к `1.1.1.1` и STUN-запрос (показывает внешний UDP-адрес), затем убирает правило.

Что меняет `udp enable`:

- **Xray** передаёт UDP клиентов в шлюз вместо блокировки, **sing-box** отправляет его в UDP-ретранслятор ISP;
- **firewall** разрешает UDP только пользователю шлюза `isp-egress` и только к адресу ретранслятора. Собственный UDP программ VPS по-прежнему заблокирован, kill switch действует;
- **QUIC (UDP/443) остаётся заблокированным**: браузеры и YouTube переходят на TCP, который через SOCKS5-ретранслятор стабильнее и быстрее. Разрешить: `sudo isp-vpn udp enable --allow-quic`;
- мониторинг и `isp-vpn check` начинают проверять UDP (STUN через шлюз).

Заработают звонки (Telegram, WhatsApp, Discord), игры и прочий UDP; ping (ICMP) — нет. В клиенте должен быть включён TUN/VPN и не запрещён UDP. Переключение перезапускает шлюз и Marzban (VPN переподключится за несколько секунд); если проверка после переключения не прошла, прежние настройки возвращаются. При `proxy set` с включённым UDP новый прокси проверяется и на UDP: без поддержки UDP смена отклоняется — сначала выполните `udp disable`.

## Проверки, журналы и резервные копии

```bash
sudo isp-vpn status
sudo isp-vpn check
sudo systemctl status isp-vpn-egress isp-vpn-web isp-vpn-marzban --no-pager
sudo journalctl -u isp-vpn-egress -u isp-vpn-web -u isp-vpn-marzban -n 100 --no-pager
```

`check` проверяет с сервера выход через ISP, HTTPS, подписку и UDP (если включён). Ошибки Nginx пишутся в journald (`journalctl -u isp-vpn-web`).

### Проверка с клиента

Работу маршрута из своей сети проверяйте на устройстве с включённым VPN:

- **TCP:** [api.ipify.org](https://api.ipify.org) или любой «мой IP» показывает IP ISP, а не VPS и не домашний;
- **UDP:** [browserleaks.com/webrtc](https://browserleaks.com/webrtc) — публичный адрес, найденный через STUN (это UDP), тоже IP ISP; на практике — звонок в Telegram или WhatsApp;
- **DNS:** [browserleaks.com/dns](https://browserleaks.com/dns) не показывает DNS-серверы домашнего провайдера;
- после смены транспорта или SNI скачайте файл больше 100 КиБ: на некоторых сетях соединение «замерзает» после первых килобайт.

| Каталог | Содержимое |
| --- | --- |
| `/var/lib/marzban/` | SQLite-база и базовый конфиг Xray |
| `/etc/isp-vpn/` | шлюз, HTTPS, действующий ISP в `runtime.json`, токен Telegram |
| `/opt/isp-vpn/` | Compose и окружение Marzban |
| `/usr/local/lib/isp-vpn/` | команда `isp-vpn` и ядро Xray `xray-<версия>/` (обёртка `xray` + `xray-core`) |
| `/var/lib/isp-vpn/` | реквизиты администратора, состояние установки, мониторинга и изменений |
| `/var/backups/isp-vpn/` | резервные копии миграции |
| `/etc/letsencrypt/` | сертификаты и данные ACME |

Для согласованной копии остановите Marzban (`systemctl stop isp-vpn-marzban`), скопируйте эти каталоги и запустите его снова. Храните копию зашифрованной: в ней все ключи и пароли.

Сертификат продлевает `isp-vpn-renew.timer` (нужен порт 80). Общий `nftables.service` замаскирован — правилами управляет `isp-vpn-guard`. `nft flush ruleset` снимает защиту — не используйте его.

## Перезагрузка и автозапуск

| Служба | Назначение |
| --- | --- |
| `isp-vpn-guard` | постоянный firewall и запрет прямого выхода (oneshot, `active (exited)`) |
| `isp-vpn-egress` | sing-box, выход через ISP |
| `isp-vpn-web` | Nginx: панель, подписки, ACME |
| `isp-vpn-marzban` | Marzban и Xray/VLESS |
| `isp-vpn-renew.timer` | продление сертификата |
| `isp-vpn-monitor.timer` | мониторинг (после `notify setup`) |
| `ssh-extra` | дополнительный SSH-порт (если настроен) |

Все запускаются после загрузки; сетевая служба (`systemd-networkd` и др.) требует `isp-vpn-guard` и стартует после него. Сообщение `System restart required` — повод для `sudo reboot`; VPN и SSH вернутся через 1–2 минуты. Проверка после загрузки:

```bash
sudo isp-vpn check
systemctl is-active isp-vpn-guard isp-vpn-egress isp-vpn-web isp-vpn-marzban isp-vpn-renew.timer
sudo journalctl -b -u isp-vpn-egress -u isp-vpn-marzban --no-pager -n 100
```

Если недоступны все SSH-порты, используйте консоль VPS в панели хостинга.

## Аварийное восстановление установки

```bash
sudo isp-vpn rollback
```

Возвращает базу и контейнер на момент первой установки, сохраняя ISP-шлюз и запрет прямого выхода; новые данные откладываются в `failed-data-*`. Для обычного обслуживания используйте `upgrade`, `admin`, `user` и `proxy`. Полный возврат прежней сетевой политики (снимает защиту ISP-only, возвращает UFW): `sudo isp-vpn rollback --allow-direct`.

## Дополнительный SSH-порт

[`ssh-port-permanent.py`](ssh-port-permanent.py) создаёт службу `ssh-extra.service` — второй экземпляр sshd на TCP/2222 с теми же ключами и настройками `/etc/ssh/sshd_config`. На сервере с isp-vpn порт добавляется в `runtime.json` и правила firewall; на обычных серверах настраиваются UFW или firewalld; при активном fail2ban создаётся jail `ssh-extra`.

```bash
sudo python3 ~/isp-vpn/ssh-port-permanent.py              # или --port 2223
sudo systemctl status ssh-extra --no-pager
sudo journalctl -u ssh-extra-setup -n 40 --no-pager
```

Установка идёт отдельным заданием systemd, поэтому сессия через временный порт может оборваться — переподключитесь: `ssh -p 2222 ubuntu@vpn.example.com`. В `~/.ssh/config` можно указать `Port 2222`; у `scp` порт задаётся флагом `-P`. Отключить: `sudo systemctl disable --now ssh-extra`.

## Разработка и тесты

```powershell
python isp-vpn\tests\build_image.py   # sing-box и Xray с проверкой SHA256 + образ Ubuntu 24.04
python isp-vpn\tests\run_checks.py    # изолированная сеть Docker, фиктивные реквизиты
python isp-vpn\isp_vpn.py render --output render   # конфиги для просмотра, без изменений системы
```

Проверяются: REALITY + Vision с Microsoft SNI на новом Xray (клиенты Xray и sing-box), TCP/DNS через аутентифицированный SOCKS5, UDP клиентов через UDP-ретранслятор и блокировка QUIC, HTTPS-fallback и PROXY protocol, kill switch, исключение для Telegram, `udp test/enable/disable`, юниты systemd, откаты, смена ISP, мониторинг, а также настоящий Marzban с новым Xray: администратор, пользователи, подписки и `upgrade`. Сертификат и внешний доступ проверяются при установке.

Архив для сервера собирает [`build_bundle.py`](../build_bundle.py): сборка воспроизводимая, секреты и кэш в архив не попадают. Документация: [Marzban](https://gozargah.github.io/marzban/en/docs/subscription), [sing-box](https://sing-box.sagernet.org/configuration/inbound/redirect/), [Xray](https://xtls.github.io/).
