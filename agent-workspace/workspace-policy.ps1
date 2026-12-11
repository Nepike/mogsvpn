param([string]$VpsName = 'vps-workspace')
$ErrorActionPreference = 'Stop'
$status = & "$env:ProgramFiles\Tailscale\tailscale.exe" status --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $status.BackendState -ne 'Running') { throw 'Connect the official Windows client first.' }
$peers = @($status.Peer.PSObject.Properties.Value | Where-Object { $_.DNSName.Split('.')[0] -eq $VpsName })
if ($peers.Count -ne 1) { throw 'Expected one matching VPS in this tailnet.' }
$src = @($status.Self.TailscaleIPs)
$dst = @($peers[0].TailscaleIPs)
foreach ($ips in @($status.Self, $peers[0])) {
    if (@($ips.TailscaleIPs).Count -ne 2) { throw 'Check both address families before generating policy.' }
}
# Fragment for a tailnet whose current inter-device policy is allow-all.
# Keep unrelated policy sections and review existing routed subnet / exit-node grants separately.
$others = @('add 100.64.0.0/10', 'add fd7a:115c:a1e0::/48') + @($dst | ForEach-Object { "remove $_" })
[ordered]@{
    ipsets = @{ 'ipset:other-tailnet-devices' = $others }
    grants = @(
        @{src=@('*'); dst=@('ipset:other-tailnet-devices'); ip=@('*')},
        @{src=$src; dst=$dst; ip=@('tcp:443','tcp:22000')}
    )
} | ConvertTo-Json -Depth 6
