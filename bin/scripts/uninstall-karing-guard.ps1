#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Uninstall the Karing TUN Guard sidecar (Scheduled Task).

.DESCRIPTION
    Removes the "Karing TUN Guard" Scheduled Task. Idempotent: if the
    task does not exist, exits silently with code 0.

    Use -Clean to also delete bin\karing-guard.log.

.PARAMETER TaskName
    Scheduled task name to remove. Default: "Karing TUN Guard".

.PARAMETER Clean
    Also delete the karing-guard.log file in bin/. Off by default so
    you keep history for diagnostics.

.EXAMPLE
    .\uninstall-karing-guard.ps1
    Remove the scheduled task only.

.EXAMPLE
    .\uninstall-karing-guard.ps1 -Clean
    Remove the scheduled task and the log file.
#>

[CmdletBinding()]
param(
    [string]$TaskName = "Karing TUN Guard",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$BinDir = Split-Path -Parent $ScriptDir
$LogFile = Join-Path $BinDir "karing-guard.log"

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    Write-Host "Task '$TaskName' is not registered; nothing to uninstall."
} else {
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        Write-Host "Task '$TaskName' unregistered."
    } catch {
        throw "Failed to unregister '$TaskName': $($_.Exception.Message)"
    }
}

if ($Clean) {
    if (Test-Path -LiteralPath $LogFile) {
        try {
            Remove-Item -LiteralPath $LogFile -Force -ErrorAction Stop
            Write-Host "Removed log: $LogFile"
        } catch {
            Write-Warning "Could not remove log '$LogFile': $($_.Exception.Message)"
        }
    } else {
        Write-Host "Log not found at '$LogFile' -- nothing to clean."
    }
}

exit 0
