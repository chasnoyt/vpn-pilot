#Requires -Version 5.1
<#
.SYNOPSIS
  Restart the vpn-pilot watchdog: graceful stop, then start. One UAC prompt.

.DESCRIPTION
  Convenience wrapper for the manual two-step flow:
      scripts\stop-watchdog.ps1   (UAC)
      bin\start.ps1               (UAC)

  Self-elevates ONCE, then runs both children already High-IL so each skips
  its own UAC prompt. Order is (optional build) -> stop -> verify-dead ->
  start. The build runs while the old watchdog still serves traffic: on
  Windows `go build` moves a busy bin\watchdog.exe aside (watchdog.exe~) and
  writes the new one, so the running binary is never in the way. Building
  after the stop kept the pilot (and every proxy consumer) down for the whole
  build -- 1.5-2 min on 2026-10-02 -- for no reason.

  Default use is a CONFIG-only restart (no rebuild needed) -- e.g. after
  editing config.yaml. For a CODE change, pass -Build to run `task build`
  first. Without elevation the build runs in the caller's own context,
  BEFORE the UAC prompt: code signing then uses the caller's certificate
  store, and a failed build leaves the running watchdog untouched.

  If console input or output is redirected, the launcher opens in a new
  console and this script returns after spawning it. With an interactive
  console the launcher runs in the foreground.

  ASCII-only by project rule: PS 5.1 reads BOM-less .ps1 as the ANSI codepage
  (cp1251 here), so em-dash / smart quotes inside strings break the parser in
  a fresh or elevated console. Keep this file pure ASCII.

.PARAMETER TimeoutSeconds
  Graceful-stop timeout passed to stop-watchdog.ps1. Default 40 seconds.

.PARAMETER Build
  Run `task build` (repo root) before the stop. A failed build aborts the
  restart with the old watchdog still running.

.PARAMETER NoGuard
  Passed through to start.ps1 (skip the Karing TUN adapter disable step).

.PARAMETER ConfigPath
  Config to start instead of the last selected one (passed through to start.ps1, which
  records it as the new selection). Default: whatever bin\configs.json last.path says.

.EXAMPLE
  .\scripts\restart.ps1
  Config-only restart (stop + start), single UAC prompt.

.EXAMPLE
  .\scripts\restart.ps1 -Build
  Rebuild (task build) while the pilot runs, then stop and start. For code changes.

.EXAMPLE
  .\scripts\restart.ps1 -ConfigPath .\config.travel.yaml
  Restart on a specific config; later plain restarts resume it.
#>
[CmdletBinding()]
param(
    [int]    $TimeoutSeconds = 40,
    [switch] $Build,
    [switch] $NoGuard,
    [string] $ConfigPath = ''
)

$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $ScriptDir

$stop  = Join-Path $ScriptDir 'stop-watchdog.ps1'
$start = [System.IO.Path]::GetFullPath((Join-Path $ScriptDir '..\bin\start.ps1'))
$exe = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
if ($ConfigPath) { $ConfigPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigPath) }

foreach ($p in @($stop, $start)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        throw "[restart] required script not found: $p"
    }
}

# ----- self-elevate ONCE so both children run High-IL with no extra UAC -----
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Build while the old watchdog still runs (see .DESCRIPTION). Returns only on
# success; a failure exits with the running watchdog untouched.
function Invoke-Build {
    Write-Host "[restart] building (task build) in $RepoRoot while the pilot keeps running ..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        & task build
        $buildRc = $LASTEXITCODE
    } catch {
        Pop-Location
        Write-Error "[restart] build invocation failed: $($_.Exception.Message). Running watchdog left untouched."
        exit 4
    }
    Pop-Location
    if ($buildRc -ne 0) {
        Write-Error "[restart] 'task build' exited $buildRc. Running watchdog left untouched -- fix the build and re-run."
        exit $buildRc
    }
}

if (-not (Test-IsAdmin)) {
    # Build here, in the caller's context, before the UAC prompt: the pilot keeps
    # serving traffic for the whole build, and signing sees the caller's own
    # certificate store (the elevated nested build hit "drive Cert not found"
    # and shipped b244 unsigned, 2026-10-02).
    if ($Build) { Invoke-Build }
    Write-Host '[restart] not elevated; self-elevating via UAC (single prompt)...' -ForegroundColor DarkGray
    $argv = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', "`"$($MyInvocation.MyCommand.Path)`"",
        '-TimeoutSeconds', $TimeoutSeconds
    )
    if ($NoGuard) { $argv += '-NoGuard' }
    if ($ConfigPath) { $argv += @('-ConfigPath', "`"$ConfigPath`"") }

    try {
        Start-Process -FilePath $exe -ArgumentList $argv -Verb RunAs -WorkingDirectory $ScriptDir | Out-Null
    } catch {
        throw "[restart] self-elevation cancelled or failed: $($_.Exception.Message)"
    }
    exit 0
}

# ----- elevated from here -----

# Started elevated with -Build (no self-elevation above): still build first.
if ($Build) { Invoke-Build }

# Step 0: warn if the machine has no egress path that survives this restart.
#
# Stopping the watchdog takes down the pilot bridge AND sing-box, so every
# proxy consumer (an agent CLI, a package manager, a browser) is left with
# whatever independent path exists. On 2026-09-15 there was none: the failover
# proxy's last leg had been pointed at a port the pilot itself had taken over,
# so every leg died together
# and the session dropped mid-rebuild with no warning. The cost of the check is
# one netstat; the cost of not having it is finding out during the outage.
function Test-IndependentEgress {
    $bridge = Get-NetTCPConnection -State Listen -LocalPort 18081 -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $bridge) { return 'no failover bridge on :18081 -- proxy consumers will lose egress during this restart' }

    $cmdline = (Get-CimInstance Win32_Process -Filter "ProcessId=$($bridge.OwningProcess)" -ErrorAction SilentlyContinue).CommandLine
    if (-not $cmdline) { return $null }   # cannot read args; say nothing rather than guess
    $m = [regex]::Match($cmdline, '--socks-port\s+(\d+)')
    if (-not $m.Success) { return 'failover bridge runs without a socks leg -- nothing survives this restart' }

    $socksPort = [int]$m.Groups[1].Value
    $socks = Get-NetTCPConnection -State Listen -LocalPort $socksPort -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $socks) { return "failover bridge's last leg :$socksPort has no listener -- nothing survives this restart" }

    # Match a prefix, not the whole name: a build while the pilot runs makes
    # `go build` rename the busy image to "watchdog.exe~", and Get-Process then
    # reports that name verbatim.
    $holder = (Get-Process -Id $socks.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    if ($holder -match '^(sing-box|watchdog)') {
        return "failover bridge's last leg :$socksPort is served by $holder -- that is the pilot itself, so it dies with this restart"
    }
    return $null
}

$egressWarning = $null
try { $egressWarning = Test-IndependentEgress } catch { $egressWarning = $null }
if ($egressWarning) {
    Write-Host "[restart] WARNING: $egressWarning" -ForegroundColor Yellow
    Write-Host '[restart] proceeding anyway; expect proxy clients to fail until the pilot is back.' -ForegroundColor Yellow
}

# Step 1: graceful stop. -NoElevate is redundant once High-IL (stop-watchdog
# only self-elevates from below-High), but pass it to be explicit and prevent
# any nested UAC in edge cases.
# Missing console handles also count as redirected.
$needsConsole = [Console]::IsInputRedirected -or [Console]::IsOutputRedirected -or -not [Environment]::UserInteractive
Write-Host '[restart] stopping watchdog (graceful)...' -ForegroundColor Cyan
& $stop -TimeoutSeconds $TimeoutSeconds -NoElevate -NoReset:$needsConsole
$stopRc = $LASTEXITCODE
if ($stopRc -ne 0) {
    Write-Error "[restart] stop-watchdog.ps1 exited $stopRc; NOT starting (avoid a second instance against a live singleton). Resolve and retry."
    exit $stopRc
}

# Step 2: independent confirmation the singleton is gone before we start/build.
$alive = Get-Process -Name 'watchdog', 'sing-box' -ErrorAction SilentlyContinue
if ($alive) {
    $names = ($alive | ForEach-Object { "$($_.Name)($($_.Id))" }) -join ', '
    Write-Error "[restart] processes still alive after stop: $names -- aborting before start."
    exit 2
}

# Step 3: start. The launcher must own a usable console for the TUI. It
# keeps running until watchdog exits so it can release the adapter guard.
Write-Host '[restart] starting watchdog...' -ForegroundColor Cyan
# -NoPicker: a restart re-launches whatever config was last selected (bin\configs.json
# last.path), it is not the place to re-ask which one. Use bin\start.ps1 directly to get
# the startup config picker, or pass -ConfigPath to pin one (it becomes the new selection).
if ($needsConsole) {
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$start`"", '-NoPicker')
    if ($NoGuard)    { $argv += '-NoGuard' }
    if ($ConfigPath) { $argv += @('-ConfigPath', "`"$ConfigPath`"") }
    $launcher = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $RepoRoot -WindowStyle Normal -PassThru
    Write-Host "[restart] launcher started in a new console (PID $($launcher.Id))." -ForegroundColor Cyan
    exit 0
}

# Hashtable splat, not an array: an array splat binds its elements POSITIONALLY, and
# "-NoPicker" then lands in start.ps1's first parameter (AdapterName) instead of the switch
# (seen live 2026-09-29: AdapterName=[-NoPicker], no --no-pick, the in-app menu ran).
$startArgs = @{ NoPicker = $true }
if ($NoGuard)    { $startArgs.NoGuard = $true }
if ($ConfigPath) { $startArgs.ConfigPath = $ConfigPath }
& $start @startArgs
exit $LASTEXITCODE
