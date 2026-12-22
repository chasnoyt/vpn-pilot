<#
.SYNOPSIS
Stop watchdog.exe (and sing-box.exe) gracefully, falling back to force-kill.
Cleans up terminal modes left behind by any unclean death.

.DESCRIPTION
The watchdog runs a Bubble Tea TUI which enables several xterm modes when
it starts: focus reporting (\e[?1004h), mouse tracking (\e[?1003h / 1002h /
1000h / 1006h), bracketed paste (\e[?2004h), alt screen (\e[?1049h). On
graceful exit Bubble Tea sends the matching disable sequences and the
terminal returns to normal.

If watchdog is killed via `Stop-Process -Force` (or TerminateProcess in
general), Go's signal handler never fires, Bubble Tea never tears down,
and those modes stay "stuck" in the terminal. Symptom: alt-tabbing prints
"[I" / "[O" into the user's shell input (raw focus-reporting escapes
without the leading ESC).

This script avoids that by:

  1. Sending WM_CLOSE via `taskkill /PID <N>` (no /F). Windows console host
     translates this into CTRL_CLOSE_EVENT for child console processes →
     Go runtime delivers os.Interrupt → watchdog's signal handler runs →
     errgroup cancel → Bubble Tea teardown → terminal modes restored.
  2. Waiting up to -TimeoutSeconds for the process(es) to actually exit.
  3. Falling back to `taskkill /F` only if graceful didn't work.
  4. Emitting a defensive terminal reset at the end -- covers the case
     where step 3 was needed, OR where the process was already
     half-dead and never sent its teardown.

USE THIS INSTEAD OF `Stop-Process -Name watchdog -Force` in scripts and
in interactive workflow. See vpn-pilot/CLAUDE.md for the project rule.

.PARAMETER TimeoutSeconds
How long to wait for graceful shutdown before force-killing. Default 40 seconds.

.PARAMETER NoReset
Skip the defensive terminal reset at the end. Use only if you're piping
this script's output somewhere that shouldn't see escape bytes.

.PARAMETER NoElevate
Skip the self-elevation re-launch. By default, if the caller's Integrity
Level is below High AND a watchdog process is alive, the script re-spawns
itself via `Start-Process -Verb RunAs -Wait` and exits with the elevated
copy's exit code. This keeps the caller's Windows Terminal tab clean
(B78). Pass -NoElevate to skip the UAC prompt and try the stop in-process
anyway -- the WARN from B76 fires, and `taskkill /F` will silently fail
with ACCESS_DENIED on an elevated target.

.EXAMPLE
.\scripts\stop-watchdog.ps1
Graceful stop, 40s timeout, terminal reset.

.EXAMPLE
.\scripts\stop-watchdog.ps1 -TimeoutSeconds 60
Allow extra time for shutdown (e.g. if doctor is mid-probe).
#>
param(
    # Allow time for sing-box teardown and CLI disconnects (Cisco took ~11s).
    [int]    $TimeoutSeconds = 40,
    [switch] $NoReset,
    # Skip the self-elevation re-launch when caller IL is below High. The
    # re-launched copy passes this so it doesn't recurse. Pass manually if
    # you want the old behaviour (just emit the WARN and try anyway).
    [switch] $NoElevate
)

$ErrorActionPreference = "Continue"

function Get-TargetProcesses {
    Get-Process -Name 'watchdog','sing-box' -ErrorAction SilentlyContinue
}

$targets = Get-TargetProcesses
if (-not $targets) {
    Write-Host "[stop] no watchdog/sing-box processes running" -ForegroundColor DarkGray
    if (-not $NoReset) {
        try { [Console]::Write("`e[?1004l`e[?2004l") } catch {}
    }
    exit 0
}

# Step 0 (B76): Integrity Level pre-flight check.
#
# Windows UIPI silently denies TerminateProcess (and therefore taskkill /F)
# when a Medium-IL process targets a High-IL process. watchdog.exe runs
# elevated (start.ps1 invokes via -Verb RunAs → High-IL). A Medium-IL caller
# (default unelevated PowerShell) gets ACCESS_DENIED from taskkill, but our
# pipe-to-$null and Step 3b verify produce a late, generic error. Emit a
# loud, actionable warning up front so the user knows BEFORE the doomed
# attempt that they need an elevated shell.
#
# IL SIDs: High = S-1-16-12288, Medium = S-1-16-8192, System = S-1-16-16384.
# We detect the caller's IL via WindowsIdentity.Groups (no whoami fork).
function Get-CallerIntegrityLevel {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        foreach ($g in $id.Groups) {
            $sid = $g.Value
            if ($sid -like 'S-1-16-*') {
                switch ($sid) {
                    'S-1-16-16384' { return @{ Sid = $sid; Name = 'System'   } }
                    'S-1-16-12288' { return @{ Sid = $sid; Name = 'High'     } }
                    'S-1-16-8448'  { return @{ Sid = $sid; Name = 'MediumPlus' } }
                    'S-1-16-8192'  { return @{ Sid = $sid; Name = 'Medium'   } }
                    'S-1-16-4096'  { return @{ Sid = $sid; Name = 'Low'      } }
                    default        { return @{ Sid = $sid; Name = 'Unknown'  } }
                }
            }
        }
    } catch {}
    return @{ Sid = $null; Name = 'Unknown' }
}

$callerIL          = Get-CallerIntegrityLevel
$hasWatchdogTarget = [bool]($targets | Where-Object { $_.Name -eq 'watchdog' })

# B76 follow-up: when caller IL is NOT clearly capable of killing a High-IL
# target (Medium, MediumPlus, Low, Unknown), self-elevate via UAC. Without
# this the graceful stop fails (`watchdog.exe stop` requires the same
# console as the target → AttachConsole+CTRL_BREAK can't reach a High-IL
# console from Medium-IL), falls through to `taskkill /F`, gets
# ACCESS_DENIED, and watchdog dies (or doesn't) with non-zero exit →
# Windows Terminal leaves a husk tab (B78). Re-launching elevated does the
# stop as High-IL → exit 0 → caller's tab closes cleanly. `-Wait` so the
# outer caller's success/failure mirrors the elevated copy's.
if ($hasWatchdogTarget -and $callerIL.Name -ne 'High' -and $callerIL.Name -ne 'System') {
    if ($NoElevate) {
        Write-Warning "[stop] Current process IL=$($callerIL.Name) (SID=$($callerIL.Sid)), target watchdog.exe likely elevated (High-IL via start.ps1 -Verb RunAs) -- taskkill /F may silently fail with ACCESS_DENIED. Re-invoke from elevated PowerShell, or via: Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','$PSCommandPath' (B76)"
    } else {
        Write-Host "[stop] caller IL=$($callerIL.Name); self-elevating via UAC..." -ForegroundColor DarkGray
        $argv = @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSCommandPath`"",'-NoElevate')
        if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) {
            $argv += @('-TimeoutSeconds', $TimeoutSeconds)
        }
        if ($NoReset) { $argv += '-NoReset' }
        $exe = (Get-Process -Id $PID).Path
        if ([string]::IsNullOrWhiteSpace($exe)) { $exe = 'powershell.exe' }
        try {
            $p = Start-Process -FilePath $exe -ArgumentList $argv -Verb RunAs -Wait -PassThru
            exit $p.ExitCode
        } catch {
            Write-Error "[stop] self-elevation cancelled or failed: $($_.Exception.Message). Re-run from an already-elevated PowerShell, or pass -NoElevate to try anyway (will likely ACCESS_DENIED)."
            exit 3
        }
    }
}

# Step 1: graceful shutdown.
#
# Preferred path -- `watchdog.exe stop`. It AttachConsole's to the running
# watchdog's console and broadcasts CTRL_BREAK, which Go maps to
# os.Interrupt → the supervisor context cancels → Bubble Tea tears down →
# watchdog exits 0 (and stops its sing-box child on the way out). Exit 0
# is what lets Windows Terminal auto-close the tab; a force-kill exits
# non-zero and WT leaves a dead "[process exited]" husk tab.
#
# Why not plain `taskkill /PID` (no /F)? It "gracefully" closes by sending
# WM_CLOSE to windows OWNED BY the target. A windowless ConPTY child
# (parent = WindowsTerminal, MainWindowHandle = 0) owns no such window, so
# from a foreign console the soft kill is a no-op and we'd always fall
# through to /F → non-zero exit → dead tab. taskkill graceful is kept only
# as a fallback for hosts where watchdog.exe can't be located.
$watchdogExe = $null
try {
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\bin\watchdog.exe'))
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $watchdogExe = $candidate }
} catch {}

# $hasWatchdogTarget already computed in Step 0 (B76 IL pre-flight).

if ($watchdogExe -and $hasWatchdogTarget) {
    Write-Host "[stop] $watchdogExe stop --timeout ${TimeoutSeconds}s -- graceful CTRL_BREAK" -ForegroundColor DarkGray
    & $watchdogExe stop --timeout "${TimeoutSeconds}s" 2>&1 | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
} else {
    if (-not $watchdogExe) {
        Write-Host "[stop] watchdog.exe not found next to scripts/..\bin -- falling back to taskkill /PID (graceful)" -ForegroundColor DarkYellow
    }
    foreach ($p in $targets) {
        Write-Host "[stop] taskkill /PID $($p.Id) ($($p.Name)) -- graceful" -ForegroundColor DarkGray
        & taskkill.exe /PID $p.Id 2>$null | Out-Null
    }
}

# Step 2: poll for exit
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    $alive = Get-TargetProcesses
    if (-not $alive) { break }
    Start-Sleep -Milliseconds 250
}

# Step 3: force-kill fallback
$alive = Get-TargetProcesses
if ($alive) {
    # Pre-compute the format strings as separate variables. Inline nested
    # interpolation (Write-Warning with $(...) inside $(...) inside the
    # outer string + literal "(es)" punctuation) historically tripped the
    # PS parser on some encodings/versions, throwing "es: not recognized".
    # Keeping each piece on its own line is parser-robust.
    $aliveNames = ($alive | ForEach-Object { "$($_.Name)($($_.Id))" }) -join ', '
    $plural     = if ($alive.Count -eq 1) { 'process' } else { 'processes' }
    Write-Warning "[stop] $($alive.Count) $plural still alive after ${TimeoutSeconds}s -- force-killing: $aliveNames"
    foreach ($p in $alive) {
        & taskkill.exe /F /PID $p.Id 2>$null | Out-Null
    }
    # Brief settle wait so subsequent commands don't race
    Start-Sleep -Milliseconds 500

    # Step 3b (B76): verify the force-kill actually took effect. Windows
    # UIPI returns ACCESS_DENIED silently when a non-elevated caller tries
    # to taskkill an elevated target -- taskkill.exe exits 1, but we
    # piped its output to $null so the caller would otherwise think the
    # stop succeeded. Re-check Get-Process and ERROR out loudly so callers
    # (e.g. start.ps1, an automation harness) don't try to launch a new instance
    # against a still-alive singleton.
    $survivors = Get-TargetProcesses
    if ($survivors) {
        $survivorNames = ($survivors | ForEach-Object { "$($_.Name)($($_.Id))" }) -join ', '
        Write-Error "[stop] force-kill FAILED for: $survivorNames -- likely UIPI mismatch (elevated target, non-elevated caller). Re-run from elevated PowerShell, or invoke via: Start-Process powershell.exe -Verb RunAs -ArgumentList ...stop-watchdog.ps1... (B76)"
        if (-not $NoReset) {
            try { [Console]::Write("`e[?1004l`e[?2004l") } catch {}
        }
        exit 2
    }
} else {
    Write-Host "[stop] graceful shutdown complete" -ForegroundColor Green
}

# Step 4: defensive terminal-mode reset -- covers force-kill path AND any
# case where Bubble Tea teardown was skipped. Safe to send always: if
# modes weren't set, the disable sequences are no-ops.
if (-not $NoReset) {
    try {
        # focus reporting, mouse tracking variants, bracketed paste,
        # cursor visibility, alt screen
        [Console]::Write("`e[?1004l`e[?1003l`e[?1002l`e[?1000l`e[?1006l`e[?2004l`e[?25h`e[?1049l")
    } catch {}
}

exit 0
