#requires -Version 7.0
<#
.SYNOPSIS
  Turn Karing's own diagnostics on (core debug log + pprof), and back off again.

.DESCRIPTION
  Karing generates its sing-box core config (service_core.json) from karing_setting.json
  every time the core starts, so editing service_core.json is pointless -- it is regenerated.
  The two knobs that matter live in karing_setting.json:

    dev.enable_debug_log : false -> log.level in the generated core config. With `error`
                           (the default) the core log and the clash-api /logs stream carry
                           ONLY errors, so an inbound being torn down and re-created leaves
                           no trace at all. Confirmed 2026-07-30: the flap windows are empty
                           in service_core.log.
    dev.pprof_port       : 0     -> experimental.debug.listen in the generated core config.
                           Non-zero exposes Go pprof on 127.0.0.1:<port>, which is the only
                           way to see WHERE the core is stuck during a stall
                           (/debug/pprof/goroutine?debug=2).

  Both are read at core start, so they need a Karing restart to take effect. This script
  therefore refuses to run while Karing is up: the Flutter UI holds the settings in memory
  and rewrites the file on exit, which would silently revert the edit.

  Edits are done as targeted text replacements (not a JSON round-trip) so every other byte of
  the file is preserved. A timestamped backup is written first and its path is printed.

.PARAMETER PprofPort
  Port for the core's pprof listener. 0 disables pprof but still allows the debug-log flip.

.PARAMETER Revert
  Restore the newest backup this script made (falls back to setting the two knobs back to
  their defaults if no backup is found).

.EXAMPLE
  # 1. quit Karing from its tray icon, then:
  pwsh -NoProfile -File scripts\karing-debug-instrument.ps1
  # 2. start Karing again; core now logs at debug level and serves pprof on 127.0.0.1:6060

.EXAMPLE
  pwsh -NoProfile -File scripts\karing-debug-instrument.ps1 -Revert
#>
[CmdletBinding()]
param(
  [int]$PprofPort = 6060,
  [switch]$Revert,
  [string]$Settings = "$env:APPDATA\karing\karing\karing_setting.json"
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-KaringStopped {
  $running = Get-Process -Name 'karing', 'karingService' -ErrorAction SilentlyContinue
  if ($running) {
    $names = ($running | ForEach-Object { "{0}(pid {1})" -f $_.ProcessName, $_.Id }) -join ', '
    throw "Karing is still running ($names). Quit it from the tray first -- the UI rewrites $Settings on exit and would revert this edit."
  }
}

function Get-Backups {
  $dir  = Split-Path -Parent $Settings
  $leaf = Split-Path -Leaf $Settings
  Get-ChildItem $dir -Filter "$leaf.bak-*" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
}

if (-not (Test-Path $Settings)) { throw "settings file not found: $Settings" }
Assert-KaringStopped

if ($Revert) {
  $bak = Get-Backups | Select-Object -First 1
  if ($bak) {
    Copy-Item $bak.FullName $Settings -Force
    "restored from backup: $($bak.FullName)"
    return
  }
  "no backup found; setting the knobs back to their defaults instead"
  $PprofPort = 0
}

$raw = Get-Content $Settings -Raw -Encoding utf8

$stamp  = (Get-Date).ToString('yyyyMMdd_HHmmss')
$backup = "$Settings.bak-$stamp"
Set-Content -Path $backup -Value $raw -Encoding utf8 -NoNewline
"backup: $backup"

$wantDebug = if ($Revert) { 'false' } else { 'true' }

# Targeted replacements. Both keys are known to exist (verified 2026-07-30); a miss is an
# error rather than a silent no-op, because "the script ran" would otherwise read as
# "the knob is on".
$patterns = @(
  @{ name = 'dev.enable_debug_log'; re = '("enable_debug_log"\s*:\s*)(true|false)'; val = $wantDebug },
  @{ name = 'dev.pprof_port';       re = '("pprof_port"\s*:\s*)(\d+)';             val = "$PprofPort" }
)

$out = $raw
foreach ($p in $patterns) {
  $m = [regex]::Matches($out, $p.re)
  if ($m.Count -ne 1) {
    throw "expected exactly 1 match for $($p.name) in $Settings, found $($m.Count) -- file layout changed, aborting (nothing written)"
  }
  $out = [regex]::Replace($out, $p.re, { param($x) $x.Groups[1].Value + $p.val })
  "set $($p.name) = $($p.val)"
}

Set-Content -Path $Settings -Value $out -Encoding utf8 -NoNewline

@"

next steps:
  1. start Karing
  2. verify the generated core config picked it up:
       (Get-Content "`$env:APPDATA\karing\karing\service_core.json" -Raw | ConvertFrom-Json).log.level
       (Get-Content "`$env:APPDATA\karing\karing\service_core.json" -Raw | ConvertFrom-Json).experimental.debug.listen
  3. core log:  `$env:APPDATA\karing\karing\service_core.log   (now debug level - it will grow fast)
  4. pprof during a stall:
       curl "http://127.0.0.1:$PprofPort/debug/pprof/goroutine?debug=2" -o goroutines.txt
  5. when done:  pwsh -NoProfile -File scripts\karing-debug-instrument.ps1 -Revert
     (debug logging on a 8 MB/day core log is not a permanent setting)
"@
