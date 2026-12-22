<#
.SYNOPSIS
    Sidecar safety-net for Karing TUN guard. Runs every minute as SYSTEM
    via Windows Scheduled Task; recovers the Karing adapter if start.ps1
    crashed without running its finally block.

.DESCRIPTION
    Reads bin\.karing-tun-guard.lock. If the watchdog PID stored there is
    no longer alive (or its process Path does not match the recorded
    watchdog_path -- defends against PID-reuse after reboot), runs
    Enable-NetAdapter on the recorded adapter and removes the lock.

    Never throws to the scheduler. Errors go to bin\karing-guard.log only.
    Exit code is always 0.

    See docs/dev/PLAN.KARING-TUN-GUARD.md (L2) for the full design.
#>

[CmdletBinding()]
param()

# Decoupled error handling: we never crash this script.
$ErrorActionPreference = "Continue"

# ----- Paths ----------------------------------------------------------

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$BinDir   = Split-Path -Parent $ScriptDir
$LockFile = Join-Path $BinDir ".karing-tun-guard.lock"
$LogFile  = Join-Path $BinDir "karing-guard.log"

# ----- Logging --------------------------------------------------------

function Write-GuardLog {
    param(
        [ValidateSet("INFO","WARN","ERROR")]
        [string]$Level,
        [string]$Message
    )
    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
    $line = "{0} {1,-5} guard-tick: {2}" -f $ts, $Level, $Message
    try {
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    } catch {
        # Last resort. We cannot afford to crash a SYSTEM scheduled task.
    }
}

# ----- Adapter helpers -----------------------------------------------

function Get-AdapterStatusSafe {
    param([string]$Name)
    try {
        return (Get-NetAdapter -Name $Name -IncludeHidden -ErrorAction Stop).Status
    } catch {
        return $null
    }
}

function Enable-AdapterSafe {
    param([string]$Name)
    $status = Get-AdapterStatusSafe -Name $Name
    if ($null -eq $status) {
        Write-GuardLog WARN "adapter '$Name' not found; cannot Enable."
        return $false
    }
    if ($status -ne "Disabled") {
        Write-GuardLog INFO "adapter '$Name' is '$status'; nothing to do."
        return $true
    }
    try {
        Enable-NetAdapter -Name $Name -Confirm:$false -ErrorAction Stop
        Write-GuardLog INFO "adapter '$Name' Enabled."
        return $true
    } catch {
        Write-GuardLog ERROR "Enable-NetAdapter '$Name' failed: $($_.Exception.Message)"
        return $false
    }
}

# ----- Lock handling -------------------------------------------------

function Read-Lock {
    if (-not (Test-Path -LiteralPath $LockFile)) {
        return $null
    }
    try {
        $raw = Get-Content -LiteralPath $LockFile -Raw -Encoding UTF8 -ErrorAction Stop
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-GuardLog ERROR "lock parse failed: $($_.Exception.Message)"
        return $null
    }
    if ($null -eq $obj.schema -or $obj.schema -ne 1) {
        Write-GuardLog WARN "lock schema mismatch (got '$($obj.schema)', expected 1); skipping tick."
        return $null
    }
    return $obj
}

function Remove-Lock {
    if (Test-Path -LiteralPath $LockFile) {
        try {
            Remove-Item -LiteralPath $LockFile -Force -ErrorAction Stop
            Write-GuardLog INFO "lock removed."
        } catch {
            Write-GuardLog WARN "lock remove failed: $($_.Exception.Message)"
        }
    }
}

# ----- Process liveness ----------------------------------------------

function Test-WatchdogAlive {
    param(
        [int]$WatchdogPid,
        [string]$WatchdogPath
    )
    try {
        $proc = Get-Process -Id $WatchdogPid -ErrorAction Stop
    } catch {
        return $false
    }
    if ($null -eq $proc) {
        return $false
    }
    if ([string]::IsNullOrWhiteSpace($WatchdogPath)) {
        return $true
    }
    $observed = $null
    try {
        $observed = $proc.Path
    } catch {
        # Some protected processes deny .Path access; treat as alive
        # to avoid false-positive recovery.
        return $true
    }
    if ([string]::IsNullOrWhiteSpace($observed)) {
        return $true
    }
    if ([string]::Equals($observed, $WatchdogPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    Write-GuardLog WARN "pid=$WatchdogPid alive but Path mismatch (expected '$WatchdogPath', got '$observed') -- treating as dead (PID-reuse?)."
    return $false
}

# ----- Main ----------------------------------------------------------

try {
    $lock = Read-Lock
    if ($null -eq $lock) {
        exit 0
    }

    $watchdogPid  = [int]$lock.watchdog_pid
    $watchdogPath = [string]$lock.watchdog_path

    # Prefer adapter_names (array, schema-1 with multi-adapter support).
    # Fall back to adapter_name (legacy single-string form) if list absent.
    $adapters = @()
    if ($null -ne $lock.adapter_names) {
        foreach ($n in $lock.adapter_names) {
            if (-not [string]::IsNullOrWhiteSpace($n)) { $adapters += [string]$n }
        }
    }
    if ($adapters.Count -eq 0) {
        $legacy = [string]$lock.adapter_name
        if (-not [string]::IsNullOrWhiteSpace($legacy)) {
            $adapters = @($legacy)
        }
    }

    if ($adapters.Count -eq 0) {
        Write-GuardLog WARN "lock has no adapter names (neither adapter_names nor adapter_name); cannot recover. Removing lock."
        Remove-Lock
        exit 0
    }

    if (Test-WatchdogAlive -WatchdogPid $watchdogPid -WatchdogPath $watchdogPath) {
        foreach ($name in $adapters) {
            $status = Get-AdapterStatusSafe -Name $name
            if ($null -ne $status -and $status -ne "Disabled") {
                Write-GuardLog INFO "watchdog pid=$watchdogPid alive; adapter '$name' is '$status' (someone else re-enabled it). No action."
            }
        }
        exit 0
    }

    Write-GuardLog INFO "watchdog pid=$watchdogPid dead; recovering $($adapters.Count) adapter(s)."
    foreach ($name in $adapters) {
        [void](Enable-AdapterSafe -Name $name)
    }
    Remove-Lock
} catch {
    Write-GuardLog ERROR "tick crashed: $($_.Exception.Message)"
}

exit 0
