# LEGACY: initial VPS bootstrap, not used by the current isp-vpn setup (see legacy/README.md).
param(
    [Parameter(Mandatory = $true)][string]$ServerHost,
    [Parameter(Mandatory = $true)][string]$SshUser,
    [string]$SshPort = "22",
    [string]$ConfigAlias = "my-vps"
)
$ErrorActionPreference = "Stop"

$SERVER_HOST = $ServerHost
$SSH_USER = $SshUser
$SSH_PORT = $SshPort

$SSH_DIR = "$HOME\.ssh"
$SSH_CONFIG = "$SSH_DIR\config"
$CONFIG_ALIAS = $ConfigAlias

Write-Host "1. Configuring SSH Config on Windows..." -ForegroundColor Cyan
if (-not (Test-Path $SSH_DIR)) { New-Item -ItemType Directory -Path $SSH_DIR | Out-Null }
if (-not (Test-Path $SSH_CONFIG)) { New-Item -ItemType File -Path $SSH_CONFIG | Out-Null }

$config_content = @"

# >>> Nepike VPS Managed Host >>>
Host $CONFIG_ALIAS
    HostName $SERVER_HOST
    User $SSH_USER
    Port $SSH_PORT
    IdentitiesOnly yes
    ServerAliveInterval 30
    ServerAliveCountMax 6
# <<< Nepike VPS Managed Host <<<
"@

$existing_config = Get-Content $SSH_CONFIG -Raw -ErrorAction SilentlyContinue
if ($existing_config -notmatch "Host $CONFIG_ALIAS") {
    Add-Content -Path $SSH_CONFIG -Value $config_content
    Write-Host "-> Connection alias added to SSH config" -ForegroundColor Green
} else {
    Write-Host "-> Connection alias already exists in SSH config" -ForegroundColor Yellow
}

Write-Host "`n2. Uploading script to VPS..." -ForegroundColor Cyan
# Безопасно копируем скрипт во временную папку на сервере
scp -P $SSH_PORT .\server_bootstrap.sh "${SSH_USER}@${SERVER_HOST}:/tmp/server_bootstrap.sh"

Write-Host "`n3. Starting installation on VPS..." -ForegroundColor Cyan
Write-Host "This will take about 10-15 minutes. Enter your password when prompted by sudo." -ForegroundColor Yellow

# Запускаем скрипт с флагом -tt для интерактивного ввода пароля sudo
ssh -tt -p $SSH_PORT "${SSH_USER}@${SERVER_HOST}" "bash /tmp/server_bootstrap.sh && rm -f /tmp/server_bootstrap.sh"

Write-Host "`n4. Opening secure SSH tunnel for Remote Desktop..." -ForegroundColor Cyan
Start-Process ssh -ArgumentList "-N", "-L", "6080:127.0.0.1:6080", $CONFIG_ALIAS -WindowStyle Hidden

Write-Host "`n=== Installation Finished Successfully! ===" -ForegroundColor Green
Write-Host "Open this link in your Windows browser: http://127.0.0" -ForegroundColor Cyan
