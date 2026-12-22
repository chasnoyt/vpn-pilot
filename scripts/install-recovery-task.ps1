#requires -RunAsAdministrator
<#
.SYNOPSIS
Registers the vpn-pilot crash-recovery scheduled task (B26).

.DESCRIPTION
The task runs `watchdog.exe recover --config <path>` at system startup as
SYSTEM, before any user session. It undoes residue a crashed watchdog
session left behind (Disabled adapters from wintunguard/route-arbitration,
stale lock file, sticky sing-box TUN routes) even when nobody starts the
watchdog again after a BSOD or power loss.

The recover subcommand refuses to run while a watchdog process is alive,
so the task is safe alongside a normal autostarted session.

.PARAMETER WatchdogExe
Absolute path to watchdog.exe. Default: bin\watchdog.exe relative to this
script's repository root.

.PARAMETER ConfigPath
Absolute path to config.yaml. Default: config.yaml in the repository root.

.PARAMETER TaskName
Scheduled task name. Default: VpnPilotCrashRecovery.

.PARAMETER Uninstall
Remove the task instead of installing it.
#>
param(
    [string]$WatchdogExe = "",
    [string]$ConfigPath = "",
    [string]$TaskName = "VpnPilotCrashRecovery",
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($WatchdogExe)) {
    $WatchdogExe = Join-Path $repoRoot 'bin\watchdog.exe'
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $repoRoot 'config.yaml'
}

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task $TaskName"
    } else {
        Write-Host "Task $TaskName is not installed; nothing to do"
    }
    return
}

if (-not (Test-Path -LiteralPath $WatchdogExe -PathType Leaf)) {
    throw "watchdog.exe not found at: $WatchdogExe"
}
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    Write-Warning "config.yaml not found at $ConfigPath -- recover will run the journal+lock sweep only until it appears"
}

$action = New-ScheduledTaskAction -Execute $WatchdogExe `
    -Argument "recover --config `"$ConfigPath`"" `
    -WorkingDirectory (Split-Path -Parent $WatchdogExe)
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
    -MultipleInstances IgnoreNew

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Replacing existing task $TaskName"
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings | Out-Null
Write-Host "Installed scheduled task $TaskName (ONSTART, SYSTEM): `"$WatchdogExe`" recover --config `"$ConfigPath`""
Write-Host "Verify after next boot: Get-ScheduledTaskInfo -TaskName $TaskName"
