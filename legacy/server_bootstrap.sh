#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== Старт серверной настройки Ubuntu 24.04 ==="

echo "-> Обновление индексов пакетов..."
sudo apt-get update && sudo apt-get upgrade -y
echo "-> Настройка автоматических обновлений безопасности..."
sudo apt-get install -y unattended-upgrades
sudo systemctl enable unattended-upgrades
sudo systemctl start unattended-upgrades

echo "-> Установка Fail2ban..."
sudo apt-get install -y fail2ban

echo "-> Настройка правил защиты SSH..."
sudo tee /etc/fail2ban/jail.local > /dev/null << 'EOF'
[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 6
findtime = 86400
bantime = 604800
EOF

sudo systemctl restart fail2ban
sudo systemctl enable fail2ban
echo "✓ Fail2ban настроен: 6 ошибок за 24 часа = бан на 7 дней."

echo "-> Настройка UFW..."
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh
echo "y" | sudo ufw enable
echo "✓ Фаервол включен. Открыт только порт SSH."

echo "-> Установка официального репозитория Node.js 20..."
sudo apt-get install -y ca-certificates curl gnupg
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://nodesource.com | sudo gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg --yes
# ИСПРАВЛЕНО: правильный путь /etc/apt/sources.list.d/
echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://nodesource.com nodistro main" | sudo tee /etc/apt/sources.list.d/nodesource.list

echo "-> Установка Node.js и npm..."
sudo apt-get update
sudo apt-get install -y nodejs

echo "-> Глобальная установка Claude Code..."
sudo npm install -g @anthropic-ai/claude-code || echo "Предупреждение: Проверьте Claude Code после перезапуска"

echo "-> Установка Docker..."
curl -fsSL https://docker.com | sh
sudo usermod -aG docker "$USER" || true
echo "✓ Docker установлен, пользователь добавлен в группу docker."

echo "-> Установка btop..."
sudo apt-get install -y btop

echo "-> Установка графического окружения и noVNC..."
sudo apt-get install -y xfce4 xfce4-goodies xorg dbus-x11 x11vnc xvfb novnc python3-websockify

echo "-> Перезапись службы удаленного стола..."
sudo systemctl stop novnc.service 2>/dev/null || true
sudo tee /etc/systemd/system/novnc.service > /dev/null << 'EOF'
[Unit]
Description=noVNC Remote Desktop Service
After=network.target

[Service]
Type=simple
User=root
Environment=DISPLAY=:1
ExecStartPre=/usr/bin/bash -c "/usr/bin/rm -f /tmp/.X1-lock"
ExecStart=/usr/bin/bash -c "/usr/bin/Xvfb :1 -screen 0 1280x820x24 & sleep 2 && /usr/bin/startxfce4 & sleep 2 && /usr/bin/x11vnc -display :1 -nopw -listen 127.0.0.1 -forever -shared & /usr/share/novnc/utils/launch.sh --vnc 127.0.0.1:5900 --listen 127.0.0.1:6080"
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable novnc.service
sudo systemctl start novnc.service

echo "=== Все компоненты успешно установлены! ==="
