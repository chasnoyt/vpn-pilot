#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-time installer for the Karing TUN Guard sidecar (Windows
    Scheduled Task).

.DESCRIPTION
    Registers a Scheduled Task named "Karing TUN Guard" that runs
    bin\scripts\karing-guard-tick.ps1 every minute as SYSTEM. The tick
    script recovers the Karing TUN adapter if start.ps1 crashed without
    running its finally block.

    Idempotent: if the task already exists, it is unregistered and
    re-registered (action paths refresh).

    See docs/dev/PLAN.KARING-TUN-GUARD.md (L2) for the full design.

.PARAMETER PowerShellExe
    Which PowerShell host to use as the action. Default: the bundled
    Windows PowerShell (powershell.exe), available on every Win10/11.
    Override to "pwsh.exe" if you want PowerShell 7+.

.PARAMETER TaskName
    Scheduled task name. Default: "Karing TUN Guard". Override only if
    you have a naming collision.

.EXAMPLE
    .\install-karing-guard.ps1
    Default install.

.EXAMPLE
    .\install-karing-guard.ps1 -PowerShellExe pwsh.exe
    Use PowerShell 7+ as the action host (must be on PATH for SYSTEM).
#>

[CmdletBinding()]
param(
    [string]$PowerShellExe = "powershell.exe",
    [string]$TaskName      = "Karing TUN Guard"
)

$ErrorActionPreference = "Stop"

# ----- Paths -----------------------------------------------------------

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$TickScript = Join-Path $ScriptDir "karing-guard-tick.ps1"

if (-not (Test-Path -LiteralPath $TickScript -PathType Leaf)) {
    throw "Tick script not found at: $TickScript. Reinstall the bin\scripts directory."
}

$TickScript = [System.IO.Path]::GetFullPath($TickScript)

Write-Host "Tick script: $TickScript"
Write-Host "PowerShell host: $PowerShellExe"
Write-Host "Task name:   $TaskName"

# ----- Build the task -------------------------------------------------

$argList = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$TickScript`""

$action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $argList

$trigger = New-ScheduledTaskTrigger `
    -Once -At (Get-Date) `
    -RepetitionInterval (New-TimeSpan -Minutes 1) `
    -RepetitionDuration (New-TimeSpan -Days 9999)

$principal = New-ScheduledTaskPrincipal `
    -UserId "SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 2) `
    -MultipleInstances IgnoreNew

$description = @"
Karing TUN guard sidecar. Runs every minute, recovers the Karing TUN
adapter if watchdog crashed without running its cleanup. See
docs/dev/PLAN.KARING-TUN-GUARD.md.
Tick script: $TickScript
"@

# ----- Register (idempotent) ------------------------------------------

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    Write-Host "Existing task '$TaskName' found; replacing..."
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
    } catch {
        throw "Failed to unregister existing task '$TaskName': $($_.Exception.Message)"
    }
}

try {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Description $description `
        -ErrorAction Stop | Out-Null
} catch {
    throw "Failed to register task '$TaskName': $($_.Exception.Message)"
}

Write-Host ""
Write-Host "Installed. Verify with:"
Write-Host "    Get-ScheduledTask -TaskName '$TaskName'"
Write-Host ""
Write-Host "Inspect tick log (after first watchdog session via start.ps1):"
$logPath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $ScriptDir) 'karing-guard.log'))
Write-Host "    Get-Content `"$logPath`" -Tail 20"
