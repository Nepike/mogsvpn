# Трафик Windows и VPS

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

При основном профиле Throne перехваченные внешние запросы Windows идут по VLESS к Xray, затем через ISP-прокси. При выборе другого VPN внешний адрес определяется этим профилем. Loopback, локальные сети и системный DHCP обслуживаются согласно маршрутам Windows и правилам Throne. Панель Syncthing слушает на 127.0.0.1:8384.

У сайта, открытого в удалённом Firefox, клиентом выступает контейнер VPS. Ожидаемый внешний IPv4 этой установки — 200.203.2.151. Изображение и ввод идут через HTTPS внутри tailnet. Синхронизация файлов использует отдельный TCP-сеанс между теми же двумя узлами. Windows инициирует соединение, обе стороны могут отправлять изменения и удаления.

На физической сети при прямом маршруте виден зашифрованный UDP-транспорт между ПК и VPS. Пир может видеть внешний адрес другой стороны. На сервере исключение nftables ограничено сокетами службы, интерфейсом и портом. Координация и резервный DERP на VPS используют обычный TCP через ISP. На Windows разрешение Kill Switch привязано к пути процесса, правило DIRECT в маршрутизации — к процессу и UDP.

Для имени рабочего VPS используется MagicDNS либо точечная запись hosts с его Tailscale IPv6. Обычные DNS-запросы Windows зависят от профиля Throne и настроек приложений, включая DoH. На VPS шлюз перенаправляет классический DNS. Запись hosts и успешный IP-тест сами по себе не подтверждают отсутствие DNS-утечки. Для аудита после перезагрузки нужны фактические пакеты на внешнем интерфейсе во время запросов с уникальными именами, проверка IPv4/IPv6, HTTPS Firefox и соединения Syncthing. Учитывайте отдельно служебные исключения шлюза, в том числе DHCP, ISP endpoints и настроенные уведомления.

[Устройство серверного транспорта и откат](agent-workspace/system-tailscale.md)
