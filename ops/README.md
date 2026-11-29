# ops

Разовые скрипты обслуживания уже установленного сервера.

## server-maintenance.sh

Приводит сервер, настроенный старыми скриптами ([`legacy/`](../legacy/)), к текущему состоянию. Для новой установки не нужен. Каждый разрушающий шаг сначала показывает, что будет сделано, и спрашивает подтверждение; повторный запуск безопасен.

1. Проверка UDP через ISP-прокси (`isp-vpn udp test`, ничего не меняет). Включение — потом, `isp-vpn udp enable`.
2. Отключение и удаление рабочего стола: XFCE, VNC/noVNC, lightdm, CUPS, avahi. Загрузка по умолчанию — без графики. NetworkManager, Python, Docker, Nginx и другие нужные пакеты защищены от `autoremove`.
3. Уборка: старый контейнер `marzban-marzban-1`, `/opt/marzban` (сначала архивируется в `/var/backups/isp-vpn/`), тестовые скрипты и `~/proxy.txt` (затирается).
4. `apt update && apt upgrade`.
5. `isp-vpn upgrade`: логи Nginx в journald, юниты мониторинга и — по вашему выбору — новое ядро Xray (клиентам нужно ядро Xray ≥ 25.5 или актуальный sing-box; откат — `isp-vpn upgrade --xray bundled`).
6. Настройка уведомлений в Telegram.
7. Итоговые проверки.

Запуск — по SSH напрямую (не через этот VPN: при перезапуске Docker сессия оборвётся) и в tmux:

```powershell
python deploy.py ops/server-maintenance.sh
```

```bash
ssh -p 22 ubuntu@vpn.example.com
tmux new -s maint
sudo bash ~/server-maintenance.sh
```

Если SSH всё же оборвался: переподключитесь и выполните `tmux attach -t maint`. Журнал — `/var/log/isp-vpn-maintenance.log`.
