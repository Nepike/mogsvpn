# Личный VPN и рабочее окружение на VPS

Обычный трафик Windows обслуживает выбранный профиль Throne. Официальный Tailscale связывает ПК с системной службой на VPS. Через неё доступны Firefox по HTTPS и двусторонняя синхронизация проектов. [Установка на сервер и ПК](agent-workspace/README.md).

```text
Клиент ─VLESS+REALITY (TCP/443)──▶ VPS: Xray ─▶ sing-box ─SOCKS5 (TCP + UDP)─▶ основной ISP-прокси ─▶ Интернет
Клиент ─VLESS+REALITY (TCP/2083)─▶ VPS: Xray ─▶ sing-box ─SOCKS5 (TCP + UDP)─▶ ISP-прокси «jp»      ─▶ Интернет
```

Основной выход публикуется один раз на TCP 443 как `Main · <метка>`. Команда `sudo isp-vpn proxy default ИМЯ` переключает этот профиль, сервер и DNS. После обновления подписки остальные страны видны на своих портах. [Управление выходами](isp-vpn/README.md#несколько-isp-прокси-страны).

## Шпаргалка на каждый день

В Xray закреплённый порт текущей основной страны продолжает слушать соединения. Marzban скрывает этот профиль из подписки, пока страна выбрана основной. Сохранённая ранее ссылка на закреплённый порт может продолжать работать.

### Windows · подключение и файлы

| Что нужно | Где открыть или что выполнить |
| --- | --- |
| Подключиться к VPS | В PowerShell: `ssh -p 2222 ПОЛЬЗОВАТЕЛЬ@ДОМЕН`. Для другой установки подставьте её SSH-порт. |
| Начать проект | Создайте подпапку в `C:\CLAUDE-VPS` и дождитесь статуса «Синхронизировано» в [локальной панели Syncthing](http://127.0.0.1:8384/). На сервере она появится в `~/claude-work` владельца. |
| Исключить папку из обмена | Отредактируйте `C:\CLAUDE-VPS\sync-ignore.txt`, по одному правилу на строку. Например, `node_modules` действует на любой глубине, а `/черновики` — только в корне. |
| Узнать, какие узлы онлайн | `tailscale status` |
| Проверить путь до рабочего VPS | `tailscale ping vps-workspace`. Ответ с IP и портом пира означает прямое соединение; `via DERP(...)` означает ретрансляцию. |
| Открыть Firefox | Откройте в браузере полную HTTPS-ссылку из Tailscale Serve и добавьте в закладки. Как получить ссылку, логин и пароль — в [руководстве по Firefox](agent-workspace/README.md#как-открыть-firefox). |

### На VPS · Claude Code

| Что нужно | Команда или клавиши |
| --- | --- |
| Посмотреть проекты после входа по SSH | `ls -1d ~/claude-work/*/` |
| Открыть проект или вернуться в работающий терминал | `claude-project "мой-проект"` из любого каталога. Команда запускает Claude от пользователя `claude`. |
| Отсоединиться, оставив задачу работать | В терминале Claude нажмите **Ctrl+B**, отпустите, затем **D**. После нового входа по SSH повторите команду запуска проекта. |
| Выбрать старый разговор после выхода из Claude или перезагрузки VPS | `claude-project "мой-проект" --resume`. При живой сессии команда снова откроет её. |
| Посмотреть использование контекста | Внутри Claude введите `/context`. Список доступных команд показывает `/help`. |
| Посмотреть все живые проектные сессии | `sudo -H -u claude tmux -L claude-projects list-sessions` |

### На VPS · VPN и смена страны

| Что нужно | Команда |
| --- | --- |
| Посмотреть выходы, порты и текущий основной выход (звёздочка) | `sudo isp-vpn proxy list` |
| Проверить состояние VPN и фактический IPv4 хоста | `sudo isp-vpn status` и `curl -4fsS https://api.ipify.org; echo` |
| Проверить работоспособность шлюза и подписки | `sudo isp-vpn check` |
| Сделать Японию основной; вернуть США | `sudo isp-vpn proxy default jp` или `sudo isp-vpn proxy default main`. Это имена текущей установки. Переключаются выход VPS, Firefox и Main на TCP 443. После смены обновите подписку в Throne. |
| Проверить новые реквизиты, затем заменить прокси США | Сначала `sudo isp-vpn proxy test --file /root/new-main.txt`, затем `sudo isp-vpn proxy set main --file /root/new-main.txt`. Файл с реквизитами должен быть доступен только root. |
| Отменить последнее изменение выходов | `sudo isp-vpn proxy undo` |

Добавление стран и пользователей, получение ссылки подписки, UDP, Telegram и обновление VPN собраны в [полной шпаргалке ISP VPN](isp-vpn/README.md#шпаргалка).

### На VPS · диагностика сервера

| Что нужно | Команда |
| --- | --- |
| Проверить свободную память, swap и диск | `free -h` и `df -h /` |
| Посмотреть контейнеры и их состояние | `docker ps --format 'table {{.Names}}\t{{.Status}}'` |
| Проверить шлюз и защиту от прямого выхода | `systemctl is-active isp-vpn-egress isp-vpn-guard` |
| Проверить Tailscale и локальные слушатели рабочих сервисов | `systemctl is-active workspace-tailscaled workspace-firefox.socket workspace-sync.socket` |
| Посмотреть последние события шлюза и Tailscale после загрузки | `sudo journalctl -b -u isp-vpn-egress -u workspace-tailscaled -n 60 --no-pager` |
| Получить приватный адрес Firefox и порт Syncthing | `sudo /usr/local/lib/workspace-ts/tailscale --socket=/run/workspace-ts/t.sock serve status` |

## Маршруты Windows и VPS

[Полная схема трафика, DNS и исключения](TRAFFIC.md).

```mermaid
flowchart TB
  subgraph PC["Windows · ваш компьютер"]
    Apps["Chrome, Telegram и другие приложения"] --> T["Throne · TUN и Kill Switch"]
    B["Вкладка удалённого Firefox"] -->|HTTPS · TCP 443| W["Официальный Tailscale"]
    S["Syncthing · папки проектов"] -->|TCP 22000| W
  end
  T --> V["Выбранный VPN-сервер"] --> I["Интернет через этот профиль"]
  W <-->|"Прямой WireGuard · UDP 41641 · около 125 мс"| TS
  W <-.-> Relay["DERP · резерв при недоступном UDP"]
  Relay <-.-> TS
  subgraph VPS["Рабочий VPS · Ubuntu"]
    TS["Системный Tailscale · Serve"]
    TS -->|HTTPS → локальный сокет| F["Firefox в Docker"]
    TS -->|TCP → локальный порт| SY["Syncthing в Docker"]
    SY <--> P["~/claude-work · проекты"]
    C["Claude Code в SSH-терминале"] <--> P
    F --> GW["ISP-шлюз · sing-box и nftables"]
    C --> GW
  end
  GW --> ISP["Основной ISP · сейчас США"] --> Sites["Сайты и API"]
  classDef local fill:#e3f2fd,stroke:#80a8c9,color:#17364c;
  classDef transport fill:#e5f5ee,stroke:#78a992,color:#163e2c;
  classDef remote fill:#fff4dd,stroke:#c7a057,color:#513e20;
  class Apps,T,B,S,W local;
  class TS,Relay,V,GW,ISP transport;
  class F,SY,P,C remote;
```

## Возможности

- **Kill switch (fail-closed).** Правила nftables рассчитаны на блокировку прямого выхода пользовательского трафика при отказе ISP. Для транспорта и служебных функций предусмотрены исключения, описанные в схеме.
- **Несколько ISP-прокси одновременно (страны).** У каждого — свой профиль в подписке и свой порт; выбрал профиль в клиенте — сайты видят IP этого прокси, без переключения на другие, DNS — через него же. Добавление и удаление — одной командой с проверкой и откатом ([подробнее](isp-vpn/README.md#несколько-isp-прокси-страны)).
- **Marzban:** веб-панель, пользователи, лимиты, подписки для Hiddify, Throne и других клиентов.
- **REALITY** на порту 443, рядом HTTPS-панель с сертификатом Let's Encrypt.
- **UDP для звонков и игр** через UDP-ретранслятор ISP-прокси (включается одной командой; поддержка каждого прокси определяется автоматически); QUIC уходит на TCP.
- **Уведомления в Telegram** о сбоях (ISP, службы, UDP, сертификат, диск) и восстановлении.
- Команды для повседневных задач: пользователи, ISP-прокси с откатом, обновление.
- Зафиксированные версии sing-box и Xray с проверкой SHA256, транзакционные установка и обновление с автоматическим откатом.

Ограничения: прямой IPv6 и ping не работают; клиентам нужно ядро Xray ≥ 25.5 или актуальный sing-box ([подробнее](isp-vpn/README.md#ядро-xray-и-совместимость-клиентов)).

## Структура

| Путь | Назначение |
| --- | --- |
| [`isp-vpn/`](isp-vpn/) | Установщик, команда `isp-vpn` и тесты. **Руководство по серверу — [`isp-vpn/README.md`](isp-vpn/README.md)** |
| [`deploy.py`](deploy.py) | Собрать архив и загрузить его на сервер (настройки из `.env`) |
| [`build_bundle.py`](build_bundle.py) | Воспроизводимая сборка `isp-vpn-bundle.tar.gz` без секретов |
| [`agent-workspace/`](agent-workspace/) | Приватный Firefox через Tailscale, двусторонняя синхронизация проектов и установщик для Windows |
| [`ops/`](ops/) | Разовые скрипты обслуживания сервера |
| [`legacy/`](legacy/) | Старые скрипты первоначальной настройки, не используются |

## Быстрый старт VPN

Нужны Python 3 и OpenSSH-клиент на компьютере, Ubuntu 24.04 с публичным IPv4 на VPS, домен с A-записью на VPS и ISP-прокси SOCKS5 с логином и паролем.

1. Скопируйте `.env.example` в `.env` и укажите домен и SSH-доступ:

   ```ini
   VPN_DOMAIN=vpn.example.com
   SSH_HOST=vpn.example.com
   SSH_PORT=22
   SSH_USER=ubuntu
   ```

2. Создайте `proxy.txt` с одной строкой `LOGIN:PASSWORD@PUBLIC_IPV4:PORT`.
3. Загрузите архив и прокси на сервер:

   ```powershell
   python deploy.py proxy.txt
   ```

4. На сервере выполните команды, которые напечатает `deploy.py`. Дальше — по [руководству](isp-vpn/README.md#установка): подтверждение установки, реквизиты панели, подписки, Telegram.

Обновить уже установленный сервер: `python deploy.py`, затем на сервере `sudo python3 ~/isp-vpn/isp_vpn.py upgrade`. Как проверить, что трафик (TCP, UDP, DNS) действительно идёт через ISP, — [«Проверка с клиента»](isp-vpn/README.md#проверка-с-клиента).

## Секреты

В репозиторий не попадают `.env`, `proxy.txt`, `access.json`, ключи, базы и собранные архивы (см. [`.gitignore`](.gitignore)). Реквизиты ISP, пароли, ключи REALITY и токен Telegram хранятся только на сервере (`/etc/isp-vpn/`, `/var/lib/isp-vpn/`, `/var/lib/marzban/`).

## Тесты

```powershell
python isp-vpn\tests\build_image.py
python isp-vpn\tests\run_checks.py
```

Полный прогон в изолированной сети Docker с настоящими Xray, sing-box, Nginx и Marzban и фиктивными реквизитами — подробнее в [руководстве](isp-vpn/README.md#разработка-и-тесты).
