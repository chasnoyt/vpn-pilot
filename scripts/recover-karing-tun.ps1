param(
    [string[]]$ProcessName = @("karing", "karingService"),
    [string[]]$AdapterName = @("Karing TUN Network Adapter"),
    [switch]$NoStopProcesses,
    [switch]$AllowWatchdogRunning,
    [switch]$KaringOnly,
    # Aggressive -- для случаев, когда обычный pnputil /restart-device не помог.
    # Дополнительно: удаляет stale маршруты на интерфейсе, чистит ARP/DNS-кэш,
    # делает полный цикл Disable→Enable вместо PnP-restart, и закрывает
    # повисшие TCP-соединения на интерфейсе. Безопасно для прогона несколько раз.
    [switch]$Aggressive,
    # NoArpClear / NoDnsClear / NoRouteClear -- позволяют отключить отдельные
    # шаги aggressive-режима, если они почему-то ломают что-то ещё.
    [switch]$NoArpClear,
    [switch]$NoDnsClear,
    [switch]$NoRouteClear
)

$ErrorActionPreference = "Stop"

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-AnyExactAdapterName {
    param([string]$Name)

    foreach ($candidate in $AdapterName) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and $Name -ieq $candidate) {
            return $true
        }
    }
    return $false
}

function New-RecoverDevice {
    param(
        [string]$Name,
        [string]$Description,
        [string]$Status,
        [string]$PnPDeviceID,
        [string]$Source
    )

    [pscustomobject]@{
        Name        = $Name
        Description = $Description
        Status      = $Status
        PnPDeviceID = $PnPDeviceID
        Source      = $Source
    }
}

function Test-RecoverCandidate {
    param(
        [string]$Name,
        [string]$Description,
        [string]$PnPDeviceID
    )

    $text = ("{0} {1} {2}" -f $Name, $Description, $PnPDeviceID).ToLowerInvariant()
    if (Test-AnyExactAdapterName -Name $Name) {
        return $true
    }
    if ($text.Contains("karing") -and ($text.Contains("tun") -or $text.Contains("wintun"))) {
        return $true
    }
    if (-not $KaringOnly -and ($text.Contains("wintun") -or $PnPDeviceID -like "SWD\Wintun\*")) {
        return $true
    }
    return $false
}

function Get-NetAdapterRecoverDevices {
    try {
        $rows = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Select-Object Name, InterfaceDescription, Status, PnPDeviceID)
    } catch {
        Write-Warning "Get-NetAdapter failed: $($_.Exception.Message)"
        return @()
    }

    $out = @()
    foreach ($row in $rows) {
        if (Test-RecoverCandidate -Name $row.Name -Description $row.InterfaceDescription -PnPDeviceID $row.PnPDeviceID) {
            $out += New-RecoverDevice -Name $row.Name -Description $row.InterfaceDescription -Status $row.Status -PnPDeviceID $row.PnPDeviceID -Source "Get-NetAdapter"
        }
    }
    return $out
}

function Get-PnpRecoverDevices {
    try {
        $rows = @(Get-PnpDevice -Class Net -ErrorAction Stop |
            Select-Object FriendlyName, Status, InstanceId)
    } catch {
        Write-Warning "Get-PnpDevice failed: $($_.Exception.Message)"
        return @()
    }

    $out = @()
    foreach ($row in $rows) {
        if (Test-RecoverCandidate -Name $row.FriendlyName -Description "" -PnPDeviceID $row.InstanceId) {
            $out += New-RecoverDevice -Name $row.FriendlyName -Description "" -Status $row.Status -PnPDeviceID $row.InstanceId -Source "Get-PnpDevice"
        }
    }
    return $out
}

function Get-RecoverDevices {
    $seen = @{}
    $out = @()
    $netDevices = @(Get-NetAdapterRecoverDevices)
    $pnpDevices = @(Get-PnpRecoverDevices)
    foreach ($device in @($netDevices + $pnpDevices)) {
        if ($null -eq $device) {
            continue
        }
        $key = $device.PnPDeviceID
        if ([string]::IsNullOrWhiteSpace($key)) {
            $key = $device.Name
        }
        $key = $key.ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($key) -or $seen.ContainsKey($key)) {
            continue
        }
        $seen[$key] = $true
        $out += $device
    }
    return @($out | Sort-Object Name, PnPDeviceID)
}

function Show-SuspectAdapters {
    try {
        $suspects = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object {
                $text = ("{0} {1} {2}" -f $_.Name, $_.InterfaceDescription, $_.PnPDeviceID).ToLowerInvariant()
                $text.Contains("karing") -or $text.Contains("wintun") -or $text.Contains("wireguard") -or $text.Contains(" tun")
            } |
            Select-Object Name, InterfaceDescription, Status, PnPDeviceID)
    } catch {
        Write-Warning "Could not list suspect adapters: $($_.Exception.Message)"
        return
    }

    if ($suspects.Count -eq 0) {
        Write-Host "No Karing/Wintun/WireGuard/TUN-looking adapters are visible through Get-NetAdapter."
        return
    }

    Write-Host ""
    Write-Host "Visible Karing/Wintun/WireGuard/TUN-looking adapters:"
    $suspects | Format-Table -AutoSize
}

function Stop-TargetProcesses {
    foreach ($name in $ProcessName) {
        $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($proc in $procs) {
            Write-Host "Stopping process $($proc.ProcessName) [$($proc.Id)]..."
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}

function Restart-RecoverDevice {
    param([object]$Device)

    if (-not [string]::IsNullOrWhiteSpace($Device.PnPDeviceID)) {
        Write-Host "Restarting device $($Device.Name): $($Device.PnPDeviceID)"
        & pnputil /restart-device "$($Device.PnPDeviceID)"
        return $LASTEXITCODE -eq 0
    }

    if ([string]::IsNullOrWhiteSpace($Device.Name)) {
        Write-Warning "Skipping a matched device without Name or PnPDeviceID."
        return $false
    }

    Write-Host "Restarting adapter $($Device.Name) through NetAdapter cmdlets because PnPDeviceID is empty."
    try {
        $adapter = Get-NetAdapter -IncludeHidden -Name $Device.Name -ErrorAction Stop
        if (Get-Command Restart-NetAdapter -ErrorAction SilentlyContinue) {
            $adapter | Restart-NetAdapter -Confirm:$false -ErrorAction Stop
        } else {
            $adapter | Disable-NetAdapter -Confirm:$false -ErrorAction Stop
            Start-Sleep -Seconds 1
            $adapter | Enable-NetAdapter -Confirm:$false -ErrorAction Stop
        }
        return $true
    } catch {
        Write-Warning "NetAdapter restart failed for $($Device.Name): $($_.Exception.Message)"
        return $false
    }
}

function Get-AdapterIfIndex {
    param([object]$Device)
    try {
        $a = Get-NetAdapter -IncludeHidden -Name $Device.Name -ErrorAction Stop
        return $a.ifIndex
    } catch {
        return $null
    }
}

function Clear-AdapterRoutes {
    param([int]$IfIndex, [string]$Name)
    if ($null -eq $IfIndex -or $IfIndex -le 0) {
        Write-Host "  [routes] no ifIndex for $Name, skip"
        return
    }
    try {
        $routes = @(Get-NetRoute -InterfaceIndex $IfIndex -ErrorAction SilentlyContinue |
            Where-Object {
                $_.DestinationPrefix -notmatch '^(255\.255\.255\.255/32|224\.0\.0\.0/4|ff00::/8|fe80::/64)$'
            })
        if ($routes.Count -eq 0) {
            Write-Host "  [routes] $Name (ifIndex=$IfIndex): nothing to remove"
            return
        }
        foreach ($r in $routes) {
            try {
                Remove-NetRoute -InterfaceIndex $IfIndex `
                    -DestinationPrefix $r.DestinationPrefix `
                    -Confirm:$false -ErrorAction Stop
                Write-Host "  [routes] removed $($r.DestinationPrefix) on $Name"
            } catch {
                Write-Host "  [routes] could not remove $($r.DestinationPrefix): $($_.Exception.Message)" -ForegroundColor DarkGray
            }
        }
    } catch {
        Write-Warning "  [routes] failed for $Name : $($_.Exception.Message)"
    }
}

function Clear-AdapterArp {
    param([int]$IfIndex, [string]$Name)
    if ($null -eq $IfIndex -or $IfIndex -le 0) { return }
    try {
        $cnt = @(Get-NetNeighbor -InterfaceIndex $IfIndex -ErrorAction SilentlyContinue).Count
        Remove-NetNeighbor -InterfaceIndex $IfIndex -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "  [arp] purged $cnt neighbor entries on $Name (ifIndex=$IfIndex)"
    } catch {}
}

function Clear-GlobalDns {
    try {
        Clear-DnsClientCache -ErrorAction Stop
        Write-Host "  [dns] client cache cleared"
    } catch {
        try { & ipconfig /flushdns | Out-Null; Write-Host "  [dns] ipconfig /flushdns OK" } catch {}
    }
}

function Close-AdapterConnections {
    param([int]$IfIndex, [string]$Name)
    if ($null -eq $IfIndex -or $IfIndex -le 0) { return }
    try {
        $addrs = @(Get-NetIPAddress -InterfaceIndex $IfIndex -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty IPAddress)
        if ($addrs.Count -eq 0) {
            Write-Host "  [tcp] no IP on $Name, nothing to close"
            return
        }
        $conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalAddress -in $addrs -or $_.RemoteAddress -in $addrs })
        Write-Host "  [tcp] $($conns.Count) sockets touching $Name addresses"
        # Реально мы не можем безопасно kill socket из user-mode без TCP Reset
        # инструментов; ограничимся отчётом. Disable-NetAdapter ниже всё равно
        # порвёт их на канальном уровне.
    } catch {}
}

function Force-DisableEnableAdapter {
    param([string]$Name)
    try {
        $adapter = Get-NetAdapter -IncludeHidden -Name $Name -ErrorAction Stop
        if ($adapter.Status -ne "Disabled") {
            Disable-NetAdapter -Name $Name -IncludeHidden -Confirm:$false -ErrorAction Stop
            Write-Host "  [adapter] $Name disabled"
            Start-Sleep -Milliseconds 800
        }
        Enable-NetAdapter -Name $Name -IncludeHidden -Confirm:$false -ErrorAction Stop
        Write-Host "  [adapter] $Name enabled"
        return $true
    } catch {
        Write-Warning "  [adapter] force cycle failed for $Name : $($_.Exception.Message)"
        return $false
    }
}

function Invoke-AggressiveCleanup {
    param([object]$Device)
    Write-Host ""
    Write-Host "AGGRESSIVE cleanup for: $($Device.Name) ($($Device.PnPDeviceID))" -ForegroundColor Yellow
    $ifIndex = Get-AdapterIfIndex -Device $Device
    if ($null -ne $ifIndex) {
        Write-Host "  ifIndex=$ifIndex"
        if (-not $NoRouteClear) { Clear-AdapterRoutes -IfIndex $ifIndex -Name $Device.Name }
        if (-not $NoArpClear)   { Clear-AdapterArp    -IfIndex $ifIndex -Name $Device.Name }
        Close-AdapterConnections -IfIndex $ifIndex -Name $Device.Name
    } else {
        Write-Host "  (adapter not visible right now -- skipping per-interface cleanup)"
    }
    # Force Disable → Enable вместо PnP restart, чтобы стек точно пересоздал состояние
    if (-not [string]::IsNullOrWhiteSpace($Device.Name)) {
        Force-DisableEnableAdapter -Name $Device.Name | Out-Null
    }
}

if (-not (Test-Admin)) {
    throw "Run this script from an elevated PowerShell session (Run as Administrator)."
}

Write-Host "Recovering Karing/Wintun TUN state..."
if ($Aggressive) {
    Write-Host "Mode: AGGRESSIVE (route purge, ARP clear, DNS flush, Disable->Enable cycle)" -ForegroundColor Yellow
} else {
    Write-Host "Mode: standard (pnputil /restart-device on matching adapters)"
}
Write-Host "This script does not remove devices or drivers; it only restarts matching adapters and (in aggressive mode) clears their stale state."

$routingOwners = @(Get-Process -Name "watchdog", "sing-box", "singbox" -ErrorAction SilentlyContinue)
if ($routingOwners.Count -gt 0 -and -not $AllowWatchdogRunning) {
    $names = ($routingOwners | ForEach-Object { "$($_.ProcessName)[$($_.Id)]" }) -join ", "
    throw "Close watchdog/sing-box before running this recovery task. Running process(es): $names"
}

$devices = Get-RecoverDevices
if ($devices.Count -eq 0) {
    Write-Warning "No matching Karing TUN / Wintun network devices found before scan. Running pnputil /scan-devices..."
    & pnputil /scan-devices
    $devices = Get-RecoverDevices
}

if ($devices.Count -eq 0) {
    Show-SuspectAdapters
    $mode = "Karing TUN / Wintun"
    if ($KaringOnly) {
        $mode = "Karing TUN"
    }
    throw "No matching $mode network devices found. If Karing still shows 'Failed to setup adapter', repair or reinstall Karing/Wintun components as Administrator."
}

Write-Host ""
Write-Host "Matched network device(s):"
$devices | Select-Object Name, Description, Status, PnPDeviceID, Source | Format-Table -AutoSize

if (-not $NoStopProcesses) {
    Stop-TargetProcesses
    Start-Sleep -Seconds 2
}

$failed = $false
foreach ($device in $devices) {
    Write-Host ""
    if ($Aggressive) {
        # В агрессивном режиме сначала чистим маршруты/ARP/соединения,
        # потом делаем Disable→Enable вместо pnputil.
        Invoke-AggressiveCleanup -Device $device
    } else {
        if (-not (Restart-RecoverDevice -Device $device)) {
            $failed = $true
        }
    }
}

if (-not $NoDnsClear) {
    Write-Host ""
    Write-Host "Flushing DNS client cache..."
    Clear-GlobalDns
}

Write-Host ""
Write-Host "Scanning devices..."
& pnputil /scan-devices

Write-Host ""
Write-Host "Current matched network device state:"
Get-RecoverDevices |
    Select-Object Name, Description, Status, PnPDeviceID, Source |
    Format-Table -AutoSize

if ($Aggressive) {
    Write-Host ""
    Write-Host "Post-recovery default routes (sanity check):"
    Get-NetRoute -DestinationPrefix '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric |
        Format-Table DestinationPrefix, NextHop, InterfaceAlias, RouteMetric -AutoSize
}

if ($failed) {
    throw "One or more matched devices failed to restart. If Karing TUN still fails, run with -Aggressive, or repair/reinstall Karing/Wintun as Administrator."
}

Write-Host "Done."
if (-not $Aggressive) {
    Write-Host "If the problem persists (stale routes, hanging TCP, internet broken), retry with: .\recover-karing-tun.ps1 -Aggressive"
}
Write-Host "Start Karing manually and enable TUN if you need to verify Karing's own TUN mode."
