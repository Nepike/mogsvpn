# Личный VPN и рабочее окружение на VPS

Обычный трафик Windows обслуживает выбранный профиль Throne. Официальный Tailscale связывает ПК с системной службой на VPS. Через неё доступны Firefox по HTTPS и двусторонняя синхронизация проектов. [Установка на сервер и ПК](agent-workspace/README.md).

```text
Клиент ─VLESS+REALITY (TCP/443)──▶ VPS: Xray ─▶ sing-box ─SOCKS5 (TCP + UDP)─▶ основной ISP-прокси ─▶ Интернет
Клиент ─VLESS+REALITY (TCP/2083)─▶ VPS: Xray ─▶ sing-box ─SOCKS5 (TCP + UDP)─▶ ISP-прокси «de»      ─▶ Интернет
```

## Маршруты Windows и VPS

[Полная схема трафика, DNS и исключения](TRAFFIC.md).

```mermaid
flowchart LR
    Apps[Приложения Windows] --> Throne --> VPN[Выбранный VPN] --> Net[Интернет]
    Browser[Браузер Windows] -->|HTTPS 443| TS[Официальный Tailscale]
    Sync[Syncthing Windows] -->|TCP 22000| TS
    TS -->|WireGuard UDP| VPS[workspace-tailscaled]
    TS -. DERP при недоступности прямого пути .-> VPS
    VPS -->|Serve и локальный сокет| Firefox[Firefox в Docker]
    VPS -->|Serve и локальный TCP| Files[Syncthing в Docker]
    Firefox --> GW[Шлюз ISP] --> Net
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
