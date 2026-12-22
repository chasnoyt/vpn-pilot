#Requires -Version 5.1
<#
  watch-arbitration.ps1 -- read-only verify watcher for route_arbitration: active
  (B49.verify / B101). Scans bin/watchdog.log for route-arbitration actions and
  ownership-conflict findings, and flags a SUSPECTED LOOP -- the B49 regression
  where arbRestart fired sing-box every ~5 min on a false ownership signal.

  Read-only: never mutates the log, config, or any OS state.

  Signatures (from internal/orchestrator/arbitration.go):
    arbRestart : "route arbitration (tier 2): ... re-assert its routes"
    arbBoost   : "route arbitration (tier 2): boost ... metric"
    arbDisable : "route arbitration (tier 3): Disabled competing TUN"
    capitulate : "sing-box stopped by route arbitration"
    conflict   : "default route is currently owned by" / "OS route/DNS ownership conflict"
  With B101 the complement-CIDR case reads as Info (filtered from the log), so a
  healthy run shows zero arbRestart AND a falling count of ownership conflicts.

  Usage:
    .\scripts\watch-arbitration.ps1                 # one-shot summary of the current log
    .\scripts\watch-arbitration.ps1 -Follow         # live: re-summarize every PollSeconds
    .\scripts\watch-arbitration.ps1 -SinceBoot      # only events after the last sing-box start
    .\scripts\watch-arbitration.ps1 -OutFile bin\arb-verify.log
#>
[CmdletBinding()]
param(
    [string]$LogPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'bin\watchdog.log'),
    [switch]$Follow,
    [switch]$SinceBoot,
    [int]$LoopWindowMinutes = 15,
    [int]$PollSeconds = 30,
    [string]$OutFile
)

function Get-LineTime {
    param($value)
    if ($value -is [DateTime]) { return $value }
    $dt = [DateTime]::MinValue
    if ([DateTime]::TryParse([string]$value, [ref]$dt)) { return $dt }
    return [DateTime]::MinValue
}

function Get-Category {
    param([string]$msg)
    if ($msg -match 're-assert its routes')                  { return 'arbRestart' }
    if ($msg -match 'sing-box stopped by route arbitration') { return 'arbStop' }
    if ($msg -match 'route arbitration \(tier 3\)')          { return 'arbDisable' }
    if ($msg -match 'route arbitration \(tier 2\).*boost')   { return 'arbBoost' }
    if ($msg -match 'default route is currently owned by')   { return 'conflict' }
    if ($msg -match 'OS route/DNS ownership conflict')       { return 'conflict' }
    if ($msg -match 'starting sing-box')                     { return 'sbStart' }
    return $null
}

function Read-Events {
    param([string]$path, [bool]$sinceBoot)
    $events = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $path)) { return $events }
    $lastBoot = [DateTime]::MinValue
    foreach ($line in Get-Content -LiteralPath $path -ErrorAction SilentlyContinue) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $j = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        $cat = Get-Category ([string]$j.message)
        if ($null -eq $cat) { continue }
        $t = Get-LineTime $j.time
        if ($cat -eq 'sbStart') { $lastBoot = $t }
        $events.Add([pscustomobject]@{ Time = $t; Cat = $cat; Msg = [string]$j.message })
    }
    if ($sinceBoot -and $lastBoot -gt [DateTime]::MinValue) {
        $filtered = New-Object System.Collections.Generic.List[object]
        foreach ($e in $events) { if ($e.Time -ge $lastBoot) { $filtered.Add($e) } }
        return $filtered
    }
    return $events
}

function Write-Summary {
    param([System.Collections.Generic.List[object]]$events, [int]$windowMin, [string]$outFile)

    $now = Get-Date
    $restarts = @($events | Where-Object { $_.Cat -eq 'arbRestart' })
    $inWindow = @($restarts | Where-Object { $_.Time -ge $now.AddMinutes(-$windowMin) })
    $conflicts = @($events | Where-Object { $_.Cat -eq 'conflict' }).Count
    $disables = @($events | Where-Object { $_.Cat -eq 'arbDisable' }).Count
    $boosts = @($events | Where-Object { $_.Cat -eq 'arbBoost' }).Count
    $stops = @($events | Where-Object { $_.Cat -eq 'arbStop' }).Count
    $sbStarts = @($events | Where-Object { $_.Cat -eq 'sbStart' }).Count

    $verdict = ''
    $color = 'Green'
    if ($inWindow.Count -ge 2) {
        $verdict = "LOOP SUSPECTED -- $($inWindow.Count) arbRestart within $windowMin min. Roll back: route_arbitration: passive."
        $color = 'Red'
    } elseif ($restarts.Count -gt 0) {
        $verdict = "arbRestart fired $($restarts.Count) time(s) total -- a single fire on a real transient conflict is OK; watch for repeats."
        $color = 'Yellow'
    } else {
        $verdict = 'OK so far -- no arbRestart. (B101 healthy: complement ownership reads as Info, no false conflict.)'
        $color = 'Green'
    }

    $stamp = $now.ToString('yyyy-MM-dd HH:mm:ss')
    $line1 = "[$stamp] arbRestart total=$($restarts.Count) inWindow($windowMin m)=$($inWindow.Count) | conflicts=$conflicts boost=$boosts disable=$disables stop=$stops | sbStarts=$sbStarts"
    Write-Host $line1 -ForegroundColor Cyan
    if ($restarts.Count -gt 0) {
        foreach ($r in ($restarts | Select-Object -Last 5)) {
            Write-Host ("    {0:HH:mm:ss}  {1}" -f $r.Time, $r.Msg) -ForegroundColor DarkGray
        }
    }
    Write-Host "  VERDICT: $verdict" -ForegroundColor $color

    if ($outFile) {
        Add-Content -LiteralPath $outFile -Value "$line1`r`n  VERDICT: $verdict"
    }
}

Write-Host "watch-arbitration: $LogPath (loop window ${LoopWindowMinutes}m)" -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $LogPath)) {
    Write-Warning "log not found: $LogPath"
    exit 1
}

if (-not $Follow) {
    $events = Read-Events $LogPath $SinceBoot.IsPresent
    Write-Summary $events $LoopWindowMinutes $OutFile
    exit 0
}

Write-Host "follow mode: Ctrl+C to stop; re-summarizing every ${PollSeconds}s" -ForegroundColor Cyan
while ($true) {
    $events = Read-Events $LogPath $SinceBoot.IsPresent
    Write-Summary $events $LoopWindowMinutes $OutFile
    Start-Sleep -Seconds $PollSeconds
}
