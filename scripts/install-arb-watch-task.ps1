#Requires -Version 5.1
<#
  install-arb-watch-task.ps1 -- register a per-user (non-elevated) Scheduled Task
  that runs watch-arbitration.ps1 every N minutes and appends a one-line verdict
  to bin/arb-verify.log. Hands-off observation for the route_arbitration: active
  verify (B49.verify / B101) -- nothing to keep open in a terminal.

  Read-only watcher: the task only reads bin/watchdog.log and appends to
  bin/arb-verify.log. It never mutates routes/DNS/config. Runs as the current
  user at Limited run level (no elevation, no UAC).

  Usage:
    .\scripts\install-arb-watch-task.ps1            # register (every 30 min)
    .\scripts\install-arb-watch-task.ps1 -EveryMinutes 15
    .\scripts\install-arb-watch-task.ps1 -Remove    # unregister
#>
[CmdletBinding()]
param(
    [int]$EveryMinutes = 30,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$TaskName = 'VpnPilotArbWatch'
$repoRoot = Split-Path -Parent $PSScriptRoot
$watcher = Join-Path $repoRoot 'scripts\watch-arbitration.ps1'
$outFile = Join-Path $repoRoot 'bin\arb-verify.log'

if ($Remove) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed task $TaskName" -ForegroundColor Green
    } else {
        Write-Host "Task $TaskName not present" -ForegroundColor Yellow
    }
    return
}

if (-not (Test-Path -LiteralPath $watcher)) {
    throw "watcher not found: $watcher"
}

$psArgs = @(
    '-NoProfile'
    '-WindowStyle', 'Hidden'
    '-ExecutionPolicy', 'Bypass'
    '-File', "`"$watcher`""
    '-SinceBoot'
    '-OutFile', "`"$outFile`""
)
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ($psArgs -join ' ')

$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $EveryMinutes)

$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited

$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::FromMinutes(5))

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Registered $TaskName (every $EveryMinutes min) -> $outFile" -ForegroundColor Green
Write-Host "  remove with: .\scripts\install-arb-watch-task.ps1 -Remove" -ForegroundColor DarkGray
