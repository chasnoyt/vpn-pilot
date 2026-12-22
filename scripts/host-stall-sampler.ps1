#requires -Version 7.0
<#
.SYNOPSIS
  Find out WHAT freezes this box for seconds at a time.

.DESCRIPTION
  Established 2026-07-30 (bin/diag/karing-flap-20260730-092312.*): a 1s-cadence sampler with a
  cheap loop overshot its own Start-Sleep by up to 8.08s -- 67 ticks with >1.5s of scheduling
  debt in 4.6h -- while its TCP dials came back in tens of ms. So user-mode threads on this host
  stop being scheduled for seconds, which is what made the pilot's port probe report
  "karing proxy listener dropped" (the probe was frozen, the listener was fine).

  This script measures the freeze itself and, when one happens, records the state that explains
  it. Its own sleep debt is the detector and needs no counters:

      debt = actual elapsed - requested sleep

  Cheap loop by design (the freeze detector must not be the thing that stalls): counters are
  read on a slower cadence than the debt measurement, and the expensive process walk runs only
  after a freeze is observed.

  Suspects it is aimed at, from this machine's history:
    * commit-limit exhaustion / paging  -> Committed Bytes, % Committed In Use, Pages Input/sec
    * the Docker/WSL VM balloon (vmmem) -> per-process working set in the freeze snapshot
    * disk saturation                   -> Current Disk Queue Length, % Disk Time
    * CPU oversubscription              -> Processor Queue Length

.PARAMETER Minutes
  Recording duration; self-terminates afterwards.

.PARAMETER StallMs
  Sleep debt that counts as a freeze. 1500 ms is ~50x the normal jitter measured here.

.EXAMPLE
  pwsh -NoProfile -File scripts\host-stall-sampler.ps1 -Minutes 240
#>
[CmdletBinding()]
param(
  [int]$Minutes = 240,
  [int]$StallMs = 1500,
  [int]$CounterEverySec = 5,
  [string]$OutDir = "$PSScriptRoot\..\bin\diag"
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$stamp    = (Get-Date).ToString('yyyyMMdd-HHmmss')
$tickFile = Join-Path $OutDir "host-stall-$stamp.ticks.log"
$detFile  = Join-Path $OutDir "host-stall-$stamp.detail.log"

function Write-Det([string]$msg) {
  $line = "{0} {1}" -f (Get-Date -Format 'HH:mm:ss.fff'), $msg
  Add-Content -Path $detFile -Value $line -Encoding utf8
  Write-Host $line
}

function Format-Num([double]$v) {
  return $v.ToString('F1', [Globalization.CultureInfo]::InvariantCulture)
}

# Counter snapshot. Read through CIM, NOT Get-Counter: this box is ru-RU and performance-counter
# PATHS are localized there (Russian names), so every English path silently yields nothing. CIM
# class property names are locale-independent. Cost ~50-150 ms, hence the slow cadence.
$script:cimWarned = $false
function Get-HostCounters {
  $out = [ordered]@{ commit_pct = -1.0; commit_gb = -1.0; avail_mb = -1.0; pages_in = -1.0; disk_q = -1.0; disk_pct = -1.0; cpu_q = -1.0 }
  try {
    $m = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
    $out.commit_gb = [math]::Round($m.CommittedBytes / 1GB, 2)
    if ($m.CommitLimit -gt 0) { $out.commit_pct = [math]::Round(100 * $m.CommittedBytes / $m.CommitLimit, 1) }
    $out.avail_mb = [double]$m.AvailableMBytes
    $out.pages_in = [double]$m.PagesInputPerSec

    $d = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction Stop
    $out.disk_q   = [double]$d.CurrentDiskQueueLength
    $out.disk_pct = [double]$d.PercentDiskTime

    $s = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop
    $out.cpu_q = [double]$s.ProcessorQueueLength
  } catch {
    if (-not $script:cimWarned) {
      $script:cimWarned = $true
      Write-Det ("WARN: host counters unavailable ({0}); sleep-debt detection still works" -f $_.Exception.Message.Split([char]10)[0])
    }
  }
  return $out
}

# Top CPU consumers between two Get-Process snapshots, plus their working set. Only called
# after a freeze -- a full process walk in the hot loop is what blinded the first recorder.
$script:prevCpu = @{}
function Get-TopMovers([int]$top = 6) {
  $now = @{}
  $rows = @()
  foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
    try { $cpu = $p.TotalProcessorTime.TotalSeconds } catch { continue }
    $key = "{0}:{1}" -f $p.Id, $p.ProcessName
    $now[$key] = $cpu
    if ($script:prevCpu.ContainsKey($key)) {
      $rows += [pscustomobject]@{
        name  = $p.ProcessName
        pid   = $p.Id
        dcpu  = [math]::Round($cpu - $script:prevCpu[$key], 2)
        ws_mb = [int]($p.WorkingSet64 / 1MB)
      }
    }
  }
  $script:prevCpu = $now
  return (($rows | Sort-Object dcpu -Descending | Select-Object -First $top |
    ForEach-Object { "{0}({1}) +{2}s ws={3}MB" -f $_.name, $_.pid, (Format-Num $_.dcpu), $_.ws_mb }) -join '  ')
}

"# host stall sampler | stall_threshold=${StallMs}ms counter_every=${CounterEverySec}s" |
  Set-Content -Path $tickFile -Encoding utf8
"# ts,sleep_debt_ms,commit_pct,commit_gb,avail_mb,pages_in,disk_q,disk_busy_pct,cpu_q" |
  Add-Content -Path $tickFile -Encoding utf8

$endAt = (Get-Date).AddMinutes($Minutes)
$c = Get-HostCounters
[void](Get-TopMovers)   # prime the CPU baseline
$lastCounterAt = Get-Date
$stalls = 0
$worst = 0

Write-Det ("sampler start: until {0} | commit={1}% ({2} GB) avail={3} MB" -f `
  $endAt.ToString('HH:mm:ss'), $c.commit_pct, $c.commit_gb, $c.avail_mb)

while ((Get-Date) -lt $endAt) {
  $t0 = [Diagnostics.Stopwatch]::StartNew()
  Start-Sleep -Milliseconds 1000
  $t0.Stop()
  $debt = [int]($t0.Elapsed.TotalMilliseconds - 1000)
  $now = Get-Date

  if (($now - $lastCounterAt).TotalSeconds -ge $CounterEverySec) {
    $lastCounterAt = $now
    $c = Get-HostCounters
  }

  # Every numeric field goes through Format-Num: this box is ru-RU, where -f emits
  # "78,7" and silently splits the CSV column.
  "{0},{1},{2},{3},{4},{5},{6},{7},{8}" -f $now.ToString('HH:mm:ss.fff'), $debt,
    (Format-Num $c.commit_pct), (Format-Num $c.commit_gb), (Format-Num $c.avail_mb),
    (Format-Num $c.pages_in), (Format-Num $c.disk_q), (Format-Num $c.disk_pct), (Format-Num $c.cpu_q) |
    Add-Content -Path $tickFile -Encoding utf8

  if ($debt -ge $StallMs) {
    $stalls++
    if ($debt -gt $worst) { $worst = $debt }
    # Counters first (they describe the window that just froze), then the process walk.
    $c = Get-HostCounters
    Write-Det ("STALL #{0}: sleep debt {1}ms (worst {2}ms) | commit={3}% ({4} GB) avail={5}MB pages_in={6}/s disk_q={7} disk_busy={8}% cpu_q={9}" -f `
      $stalls, $debt, $worst, $c.commit_pct, $c.commit_gb, $c.avail_mb, $c.pages_in, $c.disk_q, $c.disk_pct, $c.cpu_q)
    Write-Det ("  top movers: {0}" -f (Get-TopMovers))
    $lastCounterAt = Get-Date
  }
}

Write-Det ("sampler done: {0} stalls >= {1}ms in {2} min, worst {3}ms" -f $stalls, $StallMs, $Minutes, $worst)
