#requires -Version 7.0
<#
.SYNOPSIS
  High-cadence forensics recorder for the "karing proxy listener dropped (port 3067)" flap.

.DESCRIPTION
  v2, after the first 3 events were captured (2026-07-30, bin/diag/karing-flap-20260730-081432):
  every one of them was dial=timeout with the LISTEN row for 3067 still present, siblings
  3065/3066 slow-but-answering, and a retry 150 ms later succeeding. So the question is no
  longer "is the socket gone" (it is not) but "who exactly stalls":

    * Karing-only  -> dials to the control port (a non-Karing local Go listener) stay fast
                      while every Karing inbound crawls.
    * host-wide    -> the control port stalls in the same second.

  v1's detail block cost ~35 s of tick coverage per event (Get-NetTCPConnection over ~1000
  rows takes seconds; it also caused 6-17 s stalls in the sample loop, which polluted the very
  timing data being collected). v2 keeps the loop cheap:

    * PID resolved once, re-resolved only when the cached process disappears
    * TCP state census via GetActiveTcpConnections() (one GetTcpTable call), not Get-NetTCPConnection
    * shorter burst, no per-tick process enumeration
    * optional Karing control-API sample (active connection count) -- read-only, and the
      API secret is read at runtime and NEVER written to the output

  Read-only throughout: never touches Karing, never binds a port, never restarts anything.

.PARAMETER Minutes
  Recording duration; the script self-terminates afterwards.

.PARAMETER ControlPort
  A local listener that is NOT Karing, dialed on every tick as the host-vs-Karing control.
  Default 18083 = the pilot's own sing-box HTTP inbound (a Go accept path, like Karing's).
  It moved off 18082 on 2026-08-15 when that port became the shared durable front held by
  the node bridge -- pointing the control at a Node accept path would compare Karing against
  a different runtime and quietly invalidate the host-vs-Karing conclusion.

.EXAMPLE
  pwsh -NoProfile -File scripts\karing-flap-recorder.ps1 -Minutes 240
#>
[CmdletBinding()]
param(
  [int]$Minutes = 240,
  [int]$Port = 3067,
  [int[]]$SiblingPorts = @(3066, 3065),
  [int]$ControlPort = 18083,
  [int]$DialTimeoutMs = 2500,
  [string]$KaringConfig = "$env:APPDATA\karing\karing\service_core.json",
  [string]$OutDir = "$PSScriptRoot\..\bin\diag"
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$stamp    = (Get-Date).ToString('yyyyMMdd-HHmmss')
$tickFile = Join-Path $OutDir "karing-flap-$stamp.ticks.log"
$detFile  = Join-Path $OutDir "karing-flap-$stamp.detail.log"

function Write-Det([string]$msg) {
  $line = "{0} {1}" -f (Get-Date -Format 'HH:mm:ss.fff'), $msg
  Add-Content -Path $detFile -Value $line -Encoding utf8
  Write-Host $line
}

function Format-Num([double]$v) {
  # Invariant culture: this box is ru-RU, where -f would emit "47,8" and split the CSV column.
  return $v.ToString('F1', [Globalization.CultureInfo]::InvariantCulture)
}

# One loopback connect. Result tokens: ok | timeout | ConnectionRefused | <SocketError> | exc
function Test-Dial([int]$p, [int]$timeoutMs) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $c  = [Net.Sockets.TcpClient]::new()
  try {
    $t = $c.ConnectAsync('127.0.0.1', $p)
    if ($t.Wait($timeoutMs)) {
      $sw.Stop()
      return [pscustomobject]@{ r = 'ok'; ms = (Format-Num $sw.Elapsed.TotalMilliseconds) }
    }
    $sw.Stop()
    return [pscustomobject]@{ r = 'timeout'; ms = (Format-Num $sw.Elapsed.TotalMilliseconds) }
  } catch {
    $sw.Stop()
    $e = $_.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    $r = if ($e -is [Net.Sockets.SocketException]) { [string]$e.SocketErrorCode } else { 'exc' }
    return [pscustomobject]@{ r = $r; ms = (Format-Num $sw.Elapsed.TotalMilliseconds) }
  } finally {
    $c.Dispose()
  }
}

# Which of our ports currently hold a LISTEN row (single table read, no CIM).
function Get-ListenSet([int[]]$ports) {
  $set = @{}
  foreach ($e in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()) {
    if ($ports -contains $e.Port) { $set[$e.Port] = $true }
  }
  return $set
}

# State census for one port from GetActiveTcpConnections (fast); no owning PIDs there,
# which is fine -- the clients are already known from v1's capture.
function Get-StateCensus([int]$p) {
  $byState = @{}
  foreach ($c in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
    if ($c.LocalEndPoint.Port -eq $p -or $c.RemoteEndPoint.Port -eq $p) {
      $k = [string]$c.State
      $byState[$k] = 1 + ($byState[$k] ?? 0)
    }
  }
  return (($byState.GetEnumerator() | Sort-Object Name | ForEach-Object { "{0}={1}" -f $_.Key, $_.Value }) -join ' ')
}

# Karing's clash-compatible control API. The secret is read here and stays here:
# only counts are ever written to the log.
$script:apiBase = $null
$script:apiHdr  = $null
function Initialize-KaringApi {
  if (-not (Test-Path $KaringConfig)) { return $false }
  try {
    $cfg = Get-Content $KaringConfig -Raw -Encoding utf8 | ConvertFrom-Json
    $ctl = $cfg.experimental.clash_api.external_controller
    $sec = $cfg.experimental.clash_api.secret
    if (-not $ctl) { return $false }
    $script:apiBase = "http://$ctl"
    $script:apiHdr  = if ($sec) { @{ Authorization = "Bearer $sec" } } else { @{} }
    return $true
  } catch { return $false }
}

# Active connection count as the core sees it. "api=stall" is itself a finding:
# it means the whole core, not just one inbound, stopped answering.
function Get-ApiConnCount([int]$timeoutSec = 3) {
  if (-not $script:apiBase) { return [pscustomobject]@{ n = -1; ms = -1 } }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $r = Invoke-RestMethod -Uri "$($script:apiBase)/connections" -Headers $script:apiHdr -TimeoutSec $timeoutSec
    $sw.Stop()
    $n = if ($null -ne $r.connections) { @($r.connections).Count } else { -1 }
    return [pscustomobject]@{ n = $n; ms = [int]$sw.Elapsed.TotalMilliseconds }
  } catch {
    $sw.Stop()
    return [pscustomobject]@{ n = -2; ms = [int]$sw.Elapsed.TotalMilliseconds }
  }
}

function Get-ListenerPid([int]$p) {
  try {
    $row = Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction Stop | Select-Object -First 1
    return [int]$row.OwningProcess
  } catch { return 0 }
}

$allPorts = @($Port) + $SiblingPorts + @($ControlPort)
$endAt    = (Get-Date).AddMinutes($Minutes)

$corePid = Get-ListenerPid $Port
$proc    = if ($corePid -gt 0) { Get-Process -Id $corePid -ErrorAction SilentlyContinue } else { $null }
$apiOK   = Initialize-KaringApi

"# karing flap recorder v2 | port=$Port siblings=$($SiblingPorts -join ',') control=$ControlPort dial_timeout=${DialTimeoutMs}ms cadence=1s api=$apiOK" |
  Set-Content -Path $tickFile -Encoding utf8
"# ts,dial_result,dial_ms,ctl_result,ctl_ms,listen_$Port,listen_$($SiblingPorts[0]),listen_$($SiblingPorts[1]),pid,threads,handles,cpu_s,api_conns" |
  Add-Content -Path $tickFile -Encoding utf8

Write-Det ("recorder v2 start: until {0}, core pid={1}, control port={2}, karing api={3}" -f `
  $endAt.ToString('HH:mm:ss'), $corePid, $ControlPort, $apiOK)

$inAnomaly = $false
$anomalyTick = 0
$flaps = 0
$thr = -1; $hnd = -1; $cpu = -1.0
$apiConns = -1
$lastSlowAt = [datetime]::MinValue
$slowRefresh = 15   # seconds between process/API samples

while ((Get-Date) -lt $endAt) {
  $tickStart = Get-Date

  $d = Test-Dial $Port $DialTimeoutMs
  $ctl = Test-Dial $ControlPort $DialTimeoutMs
  $L = Get-ListenSet $allPorts

  if (($tickStart - $lastSlowAt).TotalSeconds -ge $slowRefresh) {
    $lastSlowAt = $tickStart
    if ($proc) { try { $proc.Refresh() } catch { $proc = $null } }
    if (-not $proc -or $proc.HasExited) {
      $newPid = Get-ListenerPid $Port
      if ($newPid -ne $corePid) { Write-Det ("PID CHANGE: core pid {0} -> {1} (Karing restarted)" -f $corePid, $newPid) }
      $corePid = $newPid
      $proc = if ($corePid -gt 0) { Get-Process -Id $corePid -ErrorAction SilentlyContinue } else { $null }
    }
    if ($proc) {
      $thr = $proc.Threads.Count; $hnd = $proc.HandleCount; $cpu = $proc.TotalProcessorTime.TotalSeconds
    } else { $thr = -1; $hnd = -1; $cpu = -1.0 }
    $apiConns = (Get-ApiConnCount).n
  }

  $line = "{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12}" -f `
    $tickStart.ToString('HH:mm:ss.fff'), $d.r, $d.ms, $ctl.r, $ctl.ms,
    [int]$L.ContainsKey($Port), [int]$L.ContainsKey($SiblingPorts[0]), [int]$L.ContainsKey($SiblingPorts[1]),
    $corePid, $thr, $hnd, (Format-Num $cpu), $apiConns
  Add-Content -Path $tickFile -Value $line -Encoding utf8

  $bad = ($d.r -ne 'ok') -or (-not $L.ContainsKey($Port))

  if ($bad -and -not $inAnomaly) {
    $inAnomaly = $true
    $anomalyTick = 0
    $flaps++
    # Everything below must stay under ~2s total so the loop keeps sampling
    # through the event (v1 spent ~35s here and went blind exactly when it mattered).
    Write-Det ("ANOMALY #{0}: dial_{1}={2}/{3}ms  control_{4}={5}/{6}ms  listen[{1}={7} {8}={9} {10}={11}]" -f `
      $flaps, $Port, $d.r, $d.ms, $ControlPort, $ctl.r, $ctl.ms,
      [int]$L.ContainsKey($Port), $SiblingPorts[0], [int]$L.ContainsKey($SiblingPorts[0]),
      $SiblingPorts[1], [int]$L.ContainsKey($SiblingPorts[1]))
    $sib = foreach ($sp in $SiblingPorts) { $s = Test-Dial $sp 1500; "{0}:{1}/{2}ms" -f $sp, $s.r, $s.ms }
    $api = Get-ApiConnCount 2
    Write-Det ("  siblings {0} | api conns={1} in {2}ms | census[{3}]" -f `
      ($sib -join ' '), $api.n, $api.ms, (Get-StateCensus $Port))
    $burst = for ($i = 0; $i -lt 3; $i++) { $b = Test-Dial $Port 1500; Start-Sleep -Milliseconds 120; "{0}/{1}ms" -f $b.r, $b.ms }
    Write-Det ("  burst {0}: {1} | core pid={2} thr={3} hnd={4} cpu={5}s" -f $Port, ($burst -join ' '), $corePid, $thr, $hnd, (Format-Num $cpu))
  } elseif ($bad -and $inAnomaly) {
    $anomalyTick++
    if ($anomalyTick % 5 -eq 0) {
      Write-Det ("  still bad ({0}s): dial={1}/{2}ms control={3}/{4}ms listen={5}" -f `
        $anomalyTick, $d.r, $d.ms, $ctl.r, $ctl.ms, [int]$L.ContainsKey($Port))
    }
  } elseif (-not $bad -and $inAnomaly) {
    $inAnomaly = $false
    Write-Det ("  ANOMALY #{0} END after ~{1}s: dial ok ({2}ms)" -f $flaps, ($anomalyTick + 1), $d.ms)
  }

  $sleep = 1000 - [int]((Get-Date) - $tickStart).TotalMilliseconds
  if ($sleep -gt 0) { Start-Sleep -Milliseconds $sleep }
}

Write-Det ("recorder done: {0} anomalies in {1} min" -f $flaps, $Minutes)
