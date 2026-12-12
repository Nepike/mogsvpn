[CmdletBinding()]
param(
    [string]$ProjectRoot = 'C:\CLAUDE-VPS',
    [switch]$InstallTailscale
)

$ErrorActionPreference = 'Stop'
$version = 'v2.2.0'
$projectPath = [IO.Path]::GetFullPath($ProjectRoot)
$setup = Join-Path $projectPath '.setup'
$app = Join-Path $setup 'syncthing'
$state = Join-Path $app 'state'
$exe = Join-Path $app 'syncthing.exe'
$configPath = Join-Path $state 'config.xml'
$taskName = 'AgentWork Syncthing'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue

if ($task -and $task.Actions[0].Execute -ne $exe) {
    throw "The existing '$taskName' task uses a different Syncthing installation. Migrate its state before changing its path."
}

if (!$task) {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 8384)
    try {
        $listener.Start()
    } catch [Net.Sockets.SocketException] {
        throw 'Port 8384 is already used. If Syncthing is running, use its existing interface.'
    } finally {
        $listener.Stop()
    }
}

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    'x86' { '386' }
    default { throw "Unsupported architecture: $env:PROCESSOR_ARCHITECTURE" }
}

if (!(Test-Path -LiteralPath $projectPath -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $projectPath
}
if ((Get-Item -LiteralPath $projectPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The project directory must not be a symbolic link or junction.'
}

$ignoreFile = Join-Path $projectPath '.stignore'
$ignore = ''
if (Test-Path -LiteralPath $ignoreFile) {
    if ((Get-Item -LiteralPath $ignoreFile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw '.stignore must not be a symbolic link.'
    }
    $ignore = [IO.File]::ReadAllText($ignoreFile)
}
$shared = Join-Path $projectPath 'sync-ignore.txt'
if (!(Test-Path -LiteralPath $shared)) {
    [IO.File]::Open($shared, [IO.FileMode]::CreateNew).Dispose()
} elseif ((Get-Item -LiteralPath $shared -Force).Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
    throw 'sync-ignore.txt must be a regular file.'
}
$updated = $ignore
if ($updated -notmatch '^/\.setup(?:\r?\n|$)') { $updated = "/.setup`n" + $updated }
if (($updated -split '\r?\n') -cnotcontains '#include sync-ignore.txt') {
    $updated = $updated.TrimEnd("`r", "`n") + "`n#include sync-ignore.txt`n"
}
if ($updated -cne $ignore) {
    # Syncthing can mark .stignore hidden. Open the existing file without FileMode.Create.
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($updated)
    $stream = [IO.File]::Open($ignoreFile, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.SetLength($bytes.Length)
    } finally {
        $stream.Dispose()
    }
}

foreach ($directory in @($setup, $app, $state)) {
    if (!(Test-Path -LiteralPath $directory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $directory
    }
    if ((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Use a regular directory: $directory"
    }
}

if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {
    $assetName = "syncthing-windows-$arch-$version.zip"
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/syncthing/syncthing/releases/tags/$version" -Headers @{'User-Agent' = 'mogsvpn-setup'}
    $asset = @($release.assets | Where-Object { $_.name -eq $assetName })
    if ($asset.Count -ne 1 -or $asset[0].digest -notmatch '^sha256:([a-f0-9]{64})$') {
        throw "The official SHA-256 digest is missing for $assetName."
    }
    $digest = $Matches[1]
    $archive = Join-Path ([IO.Path]::GetTempPath()) ("mogsvpn-" + [guid]::NewGuid() + ".zip")
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $asset[0].browser_download_url -OutFile $archive -TimeoutSec 90
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $digest) {
            throw 'Syncthing archive checksum mismatch.'
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.GetEntry("syncthing-windows-$arch-$version/syncthing.exe")
            if (!$entry) { throw 'The official archive did not contain syncthing.exe.' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $exe, $false)
        } finally {
            $zip.Dispose()
        }
    } finally {
        if (Test-Path -LiteralPath $archive -PathType Leaf) {
            Remove-Item -LiteralPath $archive
        }
    }
}

$pendingSetup = Join-Path $state '.setup-pending'
if (!(Test-Path -LiteralPath $configPath -PathType Leaf)) {
    $null = New-Item -ItemType File -Path $pendingSetup -Force
    $previousNoDefault = $env:STNODEFAULTFOLDER
    try {
        $env:STNODEFAULTFOLDER = 'true'
        & $exe generate --home $state
        if ($LASTEXITCODE -ne 0) { throw 'Syncthing configuration generation failed.' }
    } finally {
        $env:STNODEFAULTFOLDER = $previousNoDefault
    }

}
if (Test-Path -LiteralPath $pendingSetup) {
    $config = [System.Xml.XmlDocument]::new()
    $config.PreserveWhitespace = $true
    $config.Load($configPath)
    $config.configuration.options.listenAddress = 'tcp://127.0.0.1:22000'
    $config.configuration.options.natEnabled = 'false'
    $config.configuration.options.localAnnounceEnabled = 'false'
    $config.configuration.options.globalAnnounceEnabled = 'false'
    $config.configuration.options.announceLANAddresses = 'false'
    $config.configuration.options.relaysEnabled = 'false'
    $candidate = "$configPath.next"
    $config.Save($candidate)
    [IO.File]::Replace($candidate, $configPath, "$configPath.pre-setup")
    Remove-Item -LiteralPath $pendingSetup
}

$saved = [xml]([IO.File]::ReadAllText($configPath))
$options = $saved.configuration.options
if (@($options.listenAddress).Count -ne 1 -or $options.listenAddress -ne 'tcp://127.0.0.1:22000') {
    throw 'Review the existing Syncthing listen address before starting.'
}
foreach ($name in 'natEnabled', 'localAnnounceEnabled', 'globalAnnounceEnabled', 'relaysEnabled', 'announceLANAddresses') {
    if ($options.$name -ne 'false') { throw "Review the existing Syncthing option $name before starting." }
}
if (!$task) {
    $action = New-ScheduledTaskAction -Execute $exe -Argument ('serve --home "' + $state + '" --no-browser --no-console') -WorkingDirectory $app
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity
    $principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
}

Start-ScheduledTask -TaskName $taskName
$ready = $false
for ($attempt = 0; $attempt -lt 15; $attempt++) {
    try {
        $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8384/rest/noauth/health' -TimeoutSec 2
        if ($health.status -eq 'OK') {
            $ready = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 1
    }
}
if (!$ready) { throw "Syncthing did not start at 127.0.0.1:8384. Check the '$taskName' task." }

$deviceId = & $exe device-id --home $state
if ($LASTEXITCODE -ne 0) { throw 'Could not get the Windows device ID.' }
Write-Output "Device ID: $deviceId"
Write-Output "Project folder to use when accepting the share: $projectPath"
Write-Output 'Syncthing GUI: http://127.0.0.1:8384/'

if ($InstallTailscale -and !(Get-Service -Name Tailscale -ErrorAction SilentlyContinue)) {
    $tailscaleVersion = '1.106.4'
    $tailscaleArch = if ($arch -eq '386') { 'x86' } else { $arch }
    $installers = Join-Path $setup 'installers'
    $null = New-Item -ItemType Directory -Path $installers -Force
    if ((Get-Item -LiteralPath $installers -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The installers directory must not be a symbolic link or junction.'
    }
    $installer = "tailscale-setup-$tailscaleVersion-$tailscaleArch.msi"
    $msi = Join-Path $installers $installer
    $url = "https://pkgs.tailscale.com/stable/$installer"
    $checksum = (Invoke-WebRequest -UseBasicParsing -Uri "$url.sha256" -TimeoutSec 30).Content
    if ($checksum -notmatch '^\s*([a-fA-F0-9]{64})') { throw 'The official Tailscale checksum is missing.' }
    $digest = $Matches[1]
    if (!(Test-Path -LiteralPath $msi -PathType Leaf)) {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $msi -TimeoutSec 120
    }
    if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne $digest) {
        throw 'Tailscale installer checksum mismatch.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $msi
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Tailscale') {
        throw 'The Tailscale publisher signature could not be verified.'
    }
    $arguments = '/i "' + $msi + '" /qn /norestart'
    $install = Start-Process -FilePath "$env:WINDIR\System32\msiexec.exe" -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
    if ($install.ExitCode -notin @(0, 3010)) { throw "Tailscale installation failed: $($install.ExitCode)." }
    if ($install.ExitCode -eq 3010) { Write-Output 'Windows Installer requested a restart.' }
    Write-Output 'Sign in to Tailscale from the Windows system tray.'
}
