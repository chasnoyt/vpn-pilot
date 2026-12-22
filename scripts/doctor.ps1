#Requires -Version 5.1
<#
.SYNOPSIS
    One entry point for diagnosing (and narrowly repairing) the whole local
    stack: egress fronts, sing-box, fail-closed policy, underlay clients, DNS,
    routes, the supervisor, the host and the logs.

.DESCRIPTION
    Every failure in this stack reaches the user as the same sentence -- "no
    internet" or "proxy error" -- while the hop that broke, and therefore the
    fix, is different every time. This walks the chain top to bottom, branches
    on what it finds, and ends with exactly one verdict plus the next action.

        consumer -> shared front (node bridge, watchdog standby as backup)
                 -> pilot bridge -> sing-box http inbound -> underlay client
                 -> exit node

    The distinction the whole script exists for: with
    `routing.on_client_down: block` a dead underlay is a KILLSWITCH, not a
    fault. Traffic is refused on purpose, the fix is to bring the VPN client
    up, and poking the bridge does nothing. That case is reported separately
    from a genuinely broken hop because the two demand opposite actions.

    Topology is DISCOVERED, not hardcoded: ports, clients, adapters, selectors
    and the TUN address come from `sing-box.effective.json` (a generated
    artifact, so it is always what sing-box actually runs) plus a few scalars
    from config.yaml. Parameters override the discovery.

    Read-only by default.
      -Fix     performs only repairs that are ours and reversible (restart the
               bridge daemon, flush the DNS cache).
      -Repair  runs an existing recovery script BY NAME. Never automatic:
               .claude/rules/guards-recovery.md forbids acting on a signal this
               cheap without a decision.

    It never reads or prints secrets. If `clash_api.secret` is set, policy
    state is simply reported as unavailable.

    Exit codes: 0 healthy, 1 fault, 2 deliberate killswitch, 3 undetermined.

.PARAMETER Area
    Which areas to run: chain, policy, clients, dns, routes, pilot, logs, host,
    or all (default).

.PARAMETER Fix
    Apply the safe repairs instead of only naming them.

.PARAMETER Repair
    Run a specific recovery action: bridge, watchdog, karing-tun, openvpn,
    dns-cache. Elevation is delegated to the underlying script.

.PARAMETER Escape
    Print (never apply) a proxy override that bypasses the pilot entirely and
    gives a shell its internet back at the price of all split-routing rules.

.PARAMETER Quick
    Skip the slow probes: per-route lookups, TUN plane, host sampling.

.PARAMETER Json
    Emit a machine-readable summary object after the human report.

.EXAMPLE
    task doctor
    Full read-only sweep.

.EXAMPLE
    task doctor -- -Area chain,policy
    Only the egress chain and the fail-closed selector state.

.EXAMPLE
    task doctor -- -Repair watchdog
    Diagnose, then restart the pilot through scripts/restart.ps1 (UAC).
#>
[CmdletBinding()]
param(
    # No ValidateSet on these two: launched through `powershell -File` (which is
    # how the Taskfile and every scheduled caller run it) an argument is one
    # literal string, so "chain,policy" never becomes an array and a ValidateSet
    # rejects it before the script can be helpful about why.
    [string[]]$Area = @('all'),
    [switch]$Fix,
    [string[]]$Repair = @(),
    [switch]$Escape,
    [switch]$Quick,
    [switch]$Json,
    [string]$ConfigPath    = '',
    [string]$EffectivePath = '',
    [int]$SharedPort       = 0,
    [int]$BeaconPort       = 0,
    [int]$PilotPort        = 0,
    [int]$SingBoxPort      = 0,
    [string]$ClashUrl      = '',
    [string]$Target        = 'www.cloudflare.com:443',
    [string]$WatchdogLog   = '',
    [string]$UnderlayHttpPorts = '3065,3066',
    [int]$ProbeTimeoutMs   = 6000,
    [int]$SlowMs           = 1500,
    [int]$LogWindowHours   = 24
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'lib\site.ps1')
if (-not $ConfigPath)    { $ConfigPath    = Join-Path $RepoRoot 'config.yaml' }
if (-not $EffectivePath) { $EffectivePath = Join-Path $RepoRoot 'bin\sing-box\sing-box.effective.json' }
if (-not $WatchdogLog)   { $WatchdogLog   = Join-Path $RepoRoot 'bin\watchdog.log' }

$siteFile = Get-PilotSiteFile $RepoRoot
$site = if (Test-Path -LiteralPath $siteFile -PathType Leaf) { Read-PilotSiteJson $siteFile }
$BridgeTaskName = [string]$site.doctor_bridge_task_name
$BridgeTaskPath = [string]$site.doctor_bridge_task_path
$BridgeLogDir = [Environment]::ExpandEnvironmentVariables([string]$site.doctor_bridge_log_dir)
$BridgeDaemonctl = [string]$site.doctor_bridge_daemonctl

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Actions  = New-Object System.Collections.Generic.List[string]
$script:F        = @{}   # hard facts the verdict engine branches on

# Split-List accepts both shapes a caller can produce: a real array (dot-source
# or `-Command`) and one comma-separated string (`-File`, the Taskfile path).
function Split-List {
    param([string[]]$Values)
    $out = @()
    foreach ($v in $Values) {
        foreach ($part in ($v -split '[,;]')) {
            $t = $part.Trim().ToLowerInvariant()
            if ($t) { $out += $t }
        }
    }
    return , $out
}

function Assert-Allowed {
    param([string[]]$Values, [string[]]$Allowed, [string]$Name)
    $bad = @($Values | Where-Object { $Allowed -notcontains $_ })
    if ($bad.Count -gt 0) {
        throw ("unknown {0} value(s): {1}. Valid: {2}" -f $Name, ($bad -join ', '), ($Allowed -join ', '))
    }
}

$Area = Split-List $Area
Assert-Allowed -Values $Area -Allowed @('all', 'chain', 'policy', 'clients', 'dns', 'routes', 'pilot', 'logs', 'host') -Name '-Area'
$Repair = Split-List $Repair
Assert-Allowed -Values $Repair -Allowed @('bridge', 'watchdog', 'karing-tun', 'openvpn', 'dns-cache') -Name '-Repair'
$EscapePorts = @()
foreach ($p in (Split-List $UnderlayHttpPorts)) {
    $n = 0
    if ([int]::TryParse($p, [ref]$n)) { $EscapePorts += $n }
}

function Test-Area {
    param([string]$Name)
    return ($Area -contains 'all') -or ($Area -contains $Name)
}

function Add-Finding {
    param(
        [string]$Area,
        [string]$Check,
        [ValidateSet('OK', 'WARN', 'FAIL', 'INFO', 'SKIP')][string]$Status,
        [string]$Detail
    )
    $script:Findings.Add([pscustomobject]@{ Area = $Area; Check = $Check; Status = $Status; Detail = $Detail })
}

function Add-Action {
    param([string]$Text)
    if (-not $script:Actions.Contains($Text)) { $script:Actions.Add($Text) }
}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "== $Title" -ForegroundColor Cyan
}

function Write-Status {
    param([string]$Status, [string]$Text)
    $color = switch ($Status) {
        'OK'   { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        'SKIP' { 'DarkGray' }
        default { 'Gray' }
    }
    Write-Host ("  [{0,-4}] {1}" -f $Status, $Text) -ForegroundColor $color
}

function Add-Report {
    param([string]$Area, [string]$Check, [string]$Status, [string]$Detail)
    Add-Finding -Area $Area -Check $Check -Status $Status -Detail $Detail
    $line = $Check
    if ($Detail) { $line = "$Check -- $Detail" }
    Write-Status -Status $Status -Text $line
}

function Format-Age {
    param([TimeSpan]$Span)
    if ($Span.TotalSeconds -lt 90) { return ('{0:N0}s' -f $Span.TotalSeconds) }
    if ($Span.TotalMinutes -lt 90) { return ('{0:N0}m' -f $Span.TotalMinutes) }
    if ($Span.TotalHours -lt 48)   { return ('{0:N1}h' -f $Span.TotalHours) }
    '{0:N1}d' -f $Span.TotalDays
}

# ---------------------------------------------------------------- probes ----

function Get-Listener {
    param([int]$Port)
    if ($Port -le 0) { return [pscustomobject]@{ Port = $Port; Up = $false; OwnerPid = 0; Process = '-' } }
    $c = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $c) { return [pscustomobject]@{ Port = $Port; Up = $false; OwnerPid = 0; Process = '-' } }
    $name = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    if (-not $name) { $name = '(unreadable)' }
    [pscustomobject]@{ Port = $Port; Up = $true; OwnerPid = [int]$c.OwningProcess; Process = $name }
}

# Invoke-ConnectProbe speaks HTTP CONNECT by hand rather than shelling out to
# curl: the status code is the whole diagnosis here. A proxy answering 502
# (listener alive, upstream dead or refused by policy) must never be confused
# with one that refuses the TCP connect (nothing is listening at all).
function Invoke-ConnectProbe {
    param([int]$Port, [string]$TargetHostPort = $Target, [int]$TimeoutMs = 0)
    if ($TimeoutMs -le 0) { $TimeoutMs = $ProbeTimeoutMs }
    if ($Port -le 0) { return [pscustomobject]@{ Status = 'skip'; Code = 0; Ms = 0; Detail = 'port unknown' } }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $client = New-Object Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
            return [pscustomobject]@{ Status = 'timeout'; Code = 0; Ms = $sw.ElapsedMilliseconds; Detail = 'tcp connect timed out' }
        }
        $client.EndConnect($iar)
    } catch {
        return [pscustomobject]@{ Status = 'refused'; Code = 0; Ms = $sw.ElapsedMilliseconds; Detail = 'no listener (connection refused)' }
    }
    try {
        $client.ReceiveTimeout = $TimeoutMs
        $client.SendTimeout    = $TimeoutMs
        $stream = $client.GetStream()
        $req    = "CONNECT $TargetHostPort HTTP/1.1`r`nHost: $TargetHostPort`r`n`r`n"
        $bytes  = [Text.Encoding]::ASCII.GetBytes($req)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $buf  = New-Object byte[] 256
        $read = $stream.Read($buf, 0, $buf.Length)
        if ($read -le 0) {
            return [pscustomobject]@{ Status = 'no-reply'; Code = 0; Ms = $sw.ElapsedMilliseconds; Detail = 'accepted then closed without a status line' }
        }
        $line = ([Text.Encoding]::ASCII.GetString($buf, 0, $read) -split "`r`n")[0]
        $code = 0
        if ($line -match '^HTTP/1\.[01]\s+(\d{3})') { $code = [int]$Matches[1] }
        $status = switch ($code) {
            200     { 'ok' }
            502     { 'fail-closed' }
            503     { 'fail-closed' }
            default { if ($code -gt 0) { 'http-error' } else { 'garbage' } }
        }
        return [pscustomobject]@{ Status = $status; Code = $code; Ms = $sw.ElapsedMilliseconds; Detail = $line }
    } catch {
        return [pscustomobject]@{ Status = 'no-reply'; Code = 0; Ms = $sw.ElapsedMilliseconds; Detail = $_.Exception.Message }
    } finally {
        $client.Close()
    }
}

# Test-TcpConnect deliberately reads the EndConnect exception instead of
# $client.Connected: .Connected reports true after a SYN with no ACK (see
# .claude/rules/powershell-windows.md).
function Test-TcpConnect {
    param([string]$Address, [int]$Port, [int]$TimeoutMs = 2000)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $client = New-Object Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Address, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
            return [pscustomobject]@{ Ok = $false; Reason = 'timeout'; Ms = [int]$sw.ElapsedMilliseconds }
        }
        $client.EndConnect($iar)
        return [pscustomobject]@{ Ok = $true; Reason = 'connected'; Ms = [int]$sw.ElapsedMilliseconds }
    } catch {
        return [pscustomobject]@{ Ok = $false; Reason = 'refused'; Ms = [int]$sw.ElapsedMilliseconds }
    } finally {
        $client.Close()
    }
}

function New-DnsQuery {
    param([string]$Name)
    $id = Get-Random -Minimum 1 -Maximum 65535
    $out = New-Object System.Collections.Generic.List[byte]
    $out.Add([byte]($id -shr 8)); $out.Add([byte]($id -band 0xFF))
    $out.AddRange([byte[]](0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
    foreach ($label in $Name.Split('.')) {
        if (-not $label) { continue }
        $b = [Text.Encoding]::ASCII.GetBytes($label)
        $out.Add([byte]$b.Length)
        $out.AddRange($b)
    }
    $out.Add(0)
    $out.AddRange([byte[]](0x00, 0x01, 0x00, 0x01))
    return , $out.ToArray()
}

# A real RFC-1035 UDP exchange, not Test-NetConnection on TCP:53. B16 was
# misdiagnosed for days because a TCP probe to a DNS server says nothing about
# whether the resolver path works.
function Test-UdpDns {
    param([string]$Server, [string]$Name = 'example.com', [int]$TimeoutMs = 1500)
    $sw  = [Diagnostics.Stopwatch]::StartNew()
    $udp = New-Object Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($Server, 53)
        $q = New-DnsQuery -Name $Name
        [void]$udp.Send($q, $q.Length)
        $ep   = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$ep)
        return [pscustomobject]@{ Ok = ($resp.Length -gt 0); Ms = [int]$sw.ElapsedMilliseconds; Err = '' }
    } catch {
        return [pscustomobject]@{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Err = $_.Exception.Message }
    } finally {
        $udp.Close()
    }
}

function Measure-Resolve {
    param([string]$Name, [string]$Server = '')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $p = @{ Name = $Name; ErrorAction = 'Stop'; QuickTimeout = $true }
        if ($Server) { $p.Server = $Server }
        $null = Resolve-DnsName @p
        return [pscustomobject]@{ Ok = $true; Ms = [int]$sw.ElapsedMilliseconds; Err = '' }
    } catch {
        return [pscustomobject]@{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Err = $_.Exception.Message }
    }
}

function Get-ClashJson {
    param([string]$Path)
    if (-not $script:F.ClashUrl) { return $null }
    try { return Invoke-RestMethod -Uri ($script:F.ClashUrl.TrimEnd('/') + $Path) -TimeoutSec 3 } catch { return $null }
}

# ------------------------------------------------------------- discovery ----

# Get-YamlScalars is a deliberately small reader: it collects `key: value`
# scalars with their dotted path and ignores lists and inline maps. Everything
# structural (clients, selectors, ports, the TUN block) is read from the
# generated sing-box config instead, which cannot drift from what runs.
function Get-YamlScalars {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $map }
    $stack = New-Object System.Collections.Generic.List[object]
    foreach ($raw in Get-Content -LiteralPath $Path) {
        if ($raw -match '^\s*#') { continue }
        if ($raw -notmatch '^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$') { continue }
        $indent = $Matches[1].Length
        $key    = $Matches[2]
        $value  = $Matches[3]
        while ($stack.Count -gt 0 -and $stack[$stack.Count - 1].Indent -ge $indent) {
            $stack.RemoveAt($stack.Count - 1)
        }
        $parts = @()
        foreach ($s in $stack) { $parts += $s.Key }
        $parts += $key
        $full = ($parts -join '.')
        if ($value -and -not $value.StartsWith('{') -and -not $value.StartsWith('[')) {
            if ($value -notmatch '^["'']') { $value = ($value -split '\s+#')[0] }
            $map[$full] = $value.Trim().Trim('"').Trim("'")
        } else {
            $stack.Add([pscustomobject]@{ Indent = $indent; Key = $key })
        }
    }
    return $map
}

function Get-PortOf {
    param([string]$HostPort)
    if (-not $HostPort) { return 0 }
    $parts = $HostPort.Split(':')
    if ($parts.Count -lt 2) { return 0 }
    $n = 0
    if ([int]::TryParse($parts[$parts.Count - 1], [ref]$n)) { return $n }
    return 0
}

function Get-EffectiveConfig {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $raw = Get-Content -LiteralPath $Path -Raw
    $i = $raw.IndexOf('{')
    if ($i -lt 0) { return $null }
    try { return ($raw.Substring($i) | ConvertFrom-Json) } catch { return $null }
}

function Get-PeerAddress {
    param([string]$Cidr)
    if (-not $Cidr) { return '' }
    $ip = ($Cidr -split '/')[0]
    $o  = $ip.Split('.')
    if ($o.Count -ne 4) { return '' }
    $last = 0
    if (-not [int]::TryParse($o[3], [ref]$last)) { return '' }
    if ($last -ge 254) { return '' }
    return ('{0}.{1}.{2}.{3}' -f $o[0], $o[1], $o[2], ($last + 1))
}

Write-Host ''
Write-Host 'vpn-pilot doctor' -ForegroundColor White
Write-Host ("  repo   : {0}" -f $RepoRoot) -ForegroundColor DarkGray
Write-Host ("  areas  : {0}" -f ($Area -join ',')) -ForegroundColor DarkGray

$yaml = Get-YamlScalars -Path $ConfigPath
$eff  = Get-EffectiveConfig -Path $EffectivePath

if ($SharedPort  -le 0) { $SharedPort  = Get-PortOf $yaml['egress_bridge.standby.listen'] }
if ($BeaconPort  -le 0) { $BeaconPort  = Get-PortOf $yaml['egress_bridge.standby.owner_beacon'] }
if ($PilotPort   -le 0) { $PilotPort   = Get-PortOf $yaml['egress_bridge.listen'] }
if ($SingBoxPort -le 0) { $SingBoxPort = Get-PortOf $yaml['egress_bridge.upstream'] }
if (-not $ClashUrl)     { $ClashUrl    = $yaml['clash_api.url'] }
if (-not $ClashUrl)     { $ClashUrl    = 'http://127.0.0.1:9090' }

$script:F.ClashUrl     = $ClashUrl
$script:F.ConfigMode   = $yaml['singbox.config_mode']
$script:F.OnClientDown = $yaml['routing.on_client_down']
if (-not $script:F.OnClientDown) { $script:F.OnClientDown = 'pass' }
$script:F.ClashSecret  = [bool]$yaml['clash_api.secret']

# Clients, selectors and the TUN come from the generated artifact: it is what
# sing-box was actually started with, so a stale config.yaml cannot mislead us.
$clients   = @()
$selectors = @{}
$tunIface  = ''
$tunPeer   = ''
$excludes  = @()
$finalTag  = ''
if ($eff) {
    foreach ($o in $eff.outbounds) {
        switch ($o.type) {
            'socks'  { $clients += [pscustomobject]@{ Name = $o.tag; Role = 'proxy';  Port = [int]$o.server_port; Adapter = '' } }
            'http'   { $clients += [pscustomobject]@{ Name = $o.tag; Role = 'proxy';  Port = [int]$o.server_port; Adapter = '' } }
            'direct' {
                if ($o.bind_interface) {
                    $clients += [pscustomobject]@{ Name = $o.tag; Role = 'tunnel'; Port = 0; Adapter = [string]$o.bind_interface }
                }
            }
            'selector' {
                if ($o.tag -like 'pilot-via-*') { $selectors[$o.tag] = @($o.outbounds) }
            }
        }
    }
    $tunIn = $eff.inbounds | Where-Object { $_.type -eq 'tun' } | Select-Object -First 1
    if ($tunIn) {
        $tunIface = [string]$tunIn.interface_name
        $tunPeer  = Get-PeerAddress ([string](@($tunIn.address)[0]))
        $excludes = @($tunIn.route_exclude_address)
    }
    $finalTag = [string]$eff.route.final
    # Discovery fills gaps; it never overrides what the caller asked for.
    if (-not $PSBoundParameters.ContainsKey('ClashUrl') -and
        $eff.experimental -and $eff.experimental.clash_api -and $eff.experimental.clash_api.external_controller) {
        $script:F.ClashUrl = 'http://' + $eff.experimental.clash_api.external_controller
    }
    $httpIn = $eff.inbounds | Where-Object { $_.type -eq 'http' } | Select-Object -First 1
    if ($httpIn -and $SingBoxPort -le 0) { $SingBoxPort = [int]$httpIn.listen_port }
}

$defaultClient = ''
if ($finalTag) { $defaultClient = ($finalTag -replace '^pilot-via-', '') }

$script:F.SharedPort    = $SharedPort
$script:F.BeaconPort    = $BeaconPort
$script:F.PilotPort     = $PilotPort
$script:F.SingBoxPort   = $SingBoxPort
$script:F.TunIface      = $tunIface
$script:F.TunPeer       = $tunPeer
$script:F.DefaultClient = $defaultClient
$script:F.FailClosed    = ($selectors.Count -gt 0)
$script:F.Clients       = $clients

if ($eff) {
    $effAge = (Get-Date) - (Get-Item -LiteralPath $EffectivePath).LastWriteTime
    Write-Host ("  topology: {0} client(s), final={1}, tun={2}, generated {3} ago" -f $clients.Count, $finalTag, $tunIface, (Format-Age $effAge)) -ForegroundColor DarkGray
} else {
    Write-Host ("  topology: {0} not readable -- falling back to config.yaml scalars and defaults" -f $EffectivePath) -ForegroundColor DarkYellow
}

# ------------------------------------------------------------------ pilot ---

if (Test-Area 'pilot') {
    Write-Section 'Supervisor'

    # Log mtime, not Get-Process: an elevated watchdog is invisible to a
    # non-elevated shell, but its log keeps ticking while it lives.
    $wdAlive = $false
    if (Test-Path -LiteralPath $WatchdogLog) {
        $age = (Get-Date) - (Get-Item -LiteralPath $WatchdogLog).LastWriteTime
        $wdAlive = $age.TotalSeconds -lt 180
        if ($wdAlive) {
            Add-Report 'pilot' 'watchdog' 'OK' ("log written {0} ago" -f (Format-Age $age))
        } else {
            Add-Report 'pilot' 'watchdog' 'FAIL' ("log has not been written for {0} -- the supervisor is not running" -f (Format-Age $age))
        }
    } else {
        Add-Report 'pilot' 'watchdog' 'WARN' "log not found at $WatchdogLog"
    }
    $script:F.WatchdogAlive = $wdAlive

    $sb = Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($sb) {
        $upFor = 'unknown uptime'
        try { $upFor = 'up ' + (Format-Age ((Get-Date) - $sb.StartTime)) } catch { }
        Add-Report 'pilot' 'sing-box process' 'OK' ("pid {0}, {1}" -f $sb.Id, $upFor)
    } else {
        # Visible only when the doctor runs at the same integrity level.
        Add-Report 'pilot' 'sing-box process' 'INFO' 'not visible from this session (elevated process, or not running -- the inbound probe below decides)'
    }

    if ($script:F.ClashSecret) {
        Add-Report 'pilot' 'clash_api' 'SKIP' 'clash_api.secret is set; this script does not read secrets, so policy state stays unavailable'
        $script:F.ClashReachable = $null
    } else {
        $ver = Get-ClashJson '/version'
        if ($ver) {
            Add-Report 'pilot' 'clash_api' 'OK' ("{0} answers ({1})" -f $script:F.ClashUrl, $ver.version)
            $script:F.ClashReachable = $true
        } else {
            Add-Report 'pilot' 'clash_api' 'WARN' ("{0} unreachable -- sing-box is down or the api moved" -f $script:F.ClashUrl)
            $script:F.ClashReachable = $false
        }
    }

    if ($script:F.ConfigMode) {
        Add-Report 'pilot' 'config mode' 'INFO' ("{0}, on_client_down={1}" -f $script:F.ConfigMode, $script:F.OnClientDown)
    }
}

# ------------------------------------------------------------------ chain ---

if (Test-Area 'chain') {
    Write-Section 'Egress chain'

    $shared  = Get-Listener -Port $SharedPort
    $beacon  = Get-Listener -Port $BeaconPort
    $pilotL  = Get-Listener -Port $PilotPort
    $sbL     = Get-Listener -Port $SingBoxPort

    @(
        [pscustomobject]@{ Hop = 'shared front (consumers)'; Port = $SharedPort;  Listening = $shared.Up; Owner = ("{0} {1}" -f $shared.Process, $shared.OwnerPid) }
        [pscustomobject]@{ Hop = 'node bridge / beacon';     Port = $BeaconPort;  Listening = $beacon.Up; Owner = ("{0} {1}" -f $beacon.Process, $beacon.OwnerPid) }
        [pscustomobject]@{ Hop = 'pilot bridge';             Port = $PilotPort;   Listening = $pilotL.Up; Owner = ("{0} {1}" -f $pilotL.Process, $pilotL.OwnerPid) }
        [pscustomobject]@{ Hop = 'sing-box http inbound';    Port = $SingBoxPort; Listening = $sbL.Up;    Owner = ("{0} {1}" -f $sbL.Process, $sbL.OwnerPid) }
    ) | Format-Table -AutoSize | Out-String | Write-Host

    Write-Host ("  CONNECT probes to {0}:" -f $Target) -ForegroundColor DarkGray
    $probes = [ordered]@{}
    foreach ($hop in @(
        @{ n = 'shared';   p = $SharedPort },
        @{ n = 'beacon';   p = $BeaconPort },
        @{ n = 'pilot';    p = $PilotPort },
        @{ n = 'sing-box'; p = $SingBoxPort })) {
        $r = Invoke-ConnectProbe -Port $hop.p
        # A listening front that misses the first deadline is usually slow, not
        # dead, and the two point at different places: "slow" indicts the leg it
        # falls forward to, "dead" indicts the front itself. Retry once with a
        # long deadline rather than reporting a latency problem as an outage.
        if (($r.Status -in @('no-reply', 'timeout')) -and (Get-Listener -Port $hop.p).Up) {
            $retry = Invoke-ConnectProbe -Port $hop.p -TimeoutMs ($ProbeTimeoutMs * 4)
            if ($retry.Status -eq 'ok') {
                $r = [pscustomobject]@{ Status = 'slow'; Code = $retry.Code; Ms = $retry.Ms; Detail = ("answered only on a retry, after {0}ms" -f $retry.Ms) }
            } else {
                $r = $retry
            }
        } elseif ($r.Status -eq 'ok' -and $r.Ms -gt $SlowMs) {
            $r = [pscustomobject]@{ Status = 'slow'; Code = $r.Code; Ms = $r.Ms; Detail = ("answered in {0}ms" -f $r.Ms) }
        }
        $probes[$hop.n] = $r
    }
    $probes.GetEnumerator() | ForEach-Object {
        [pscustomobject]@{ Front = $_.Key; Result = $_.Value.Status; Code = $_.Value.Code; Ms = $_.Value.Ms; Detail = $_.Value.Detail }
    } | Format-Table -AutoSize | Out-String | Write-Host

    foreach ($k in $probes.Keys) {
        $p = $probes[$k]
        $status = switch ($p.Status) {
            'ok'          { 'OK' }
            'slow'        { 'WARN' }
            'fail-closed' { 'WARN' }
            'skip'        { 'SKIP' }
            default       { 'FAIL' }
        }
        Add-Finding -Area 'chain' -Check "CONNECT via $k" -Status $status -Detail ("{0} ({1})" -f $p.Status, $p.Detail)
    }

    # The node bridge names the leg it fell forward from, which is the one piece
    # of evidence no port probe can produce.
    if ($BridgeLogDir) { $nodeOut = Join-Path $BridgeLogDir 'node.out.log' }
    if ($nodeOut -and (Test-Path -LiteralPath $nodeOut)) {
        $cutoff = (Get-Date).AddHours(-1)
        $fallbacks = @()
        foreach ($line in @(Get-Content -LiteralPath $nodeOut -Tail 500 -ErrorAction SilentlyContinue)) {
            if ($line -notmatch 'served by') { continue }
            if ($line -notmatch '^\[(\S+)\]') { continue }
            $ts = [datetime]::MinValue
            if (-not [datetime]::TryParse($Matches[1], [ref]$ts)) { continue }
            if ($ts -gt $cutoff) { $fallbacks += $line }
        }
        if ($fallbacks.Count -gt 0) {
            $legs = @($fallbacks | ForEach-Object { if ($_ -match 'served by (\S+)') { $Matches[1] } }) | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }
            Add-Report 'chain' 'node bridge leg fallbacks (1h)' 'WARN' ("{0} request(s) did not get served by the first leg: {1} -- the pilot bridge is timing out and the front pays that timeout on every new connection" -f $fallbacks.Count, ($legs -join ', '))
            Add-Action ("the shared front is falling forward past the pilot bridge: check {0} for the stage (tcp_connect or connect_reply)" -f $nodeOut)
        } else {
            Add-Report 'chain' 'node bridge leg fallbacks (1h)' 'OK' 'none -- the first leg is serving every request'
        }
    }

    $script:F.SharedListener  = $shared
    $script:F.BeaconListener  = $beacon
    $script:F.PilotListener   = $pilotL
    $script:F.SingBoxListener = $sbL
    $script:F.Probes          = $probes

    # The address consumers are pinned to must be held by the durable owner.
    # The standby holding it is correct behaviour and a warning at the same
    # time: a watchdog restart then takes the consumers' address down with it.
    if ($shared.Up -and $shared.Process -eq 'watchdog') {
        Add-Report 'chain' 'shared front owner' 'WARN' 'held by the WATCHDOG standby, not the node bridge -- the backup owner is serving'
        Add-Action 'restore the durable owner: the node bridge must run with --shared-port (task doctor -- -Fix)'
    } elseif ($shared.Up) {
        Add-Report 'chain' 'shared front owner' 'OK' ("held by {0} (pid {1})" -f $shared.Process, $shared.OwnerPid)
    }

    $task = if ($BridgeTaskName -and $BridgeTaskPath) {
        Get-ScheduledTask -TaskName $BridgeTaskName -TaskPath $BridgeTaskPath -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    $script:F.BridgeTask = $task
    if ($task) {
        $st = 'WARN'
        if ($task.State -eq 'Running') { $st = 'OK' }
        Add-Report 'chain' 'bridge daemon task' $st ("{0}{1} is {2}" -f $BridgeTaskPath, $BridgeTaskName, $task.State)
    } elseif ($BridgeTaskName -and $BridgeTaskPath) {
        Add-Report 'chain' 'bridge daemon task' 'WARN' "$BridgeTaskName is not registered -- only the pilot standby can serve the shared front"
    }

    # The exit every leg ends in, probed here too: the verdict must be able to
    # name a dead exit even when the clients area was not requested.
    $script:F.DefaultClientAlive = $null
    if ($defaultClient) {
        $dc = $clients | Where-Object { $_.Name -eq $defaultClient } | Select-Object -First 1
        if ($dc -and $dc.Role -eq 'proxy') {
            $script:F.DefaultClientAlive = (Test-TcpConnect -Address '127.0.0.1' -Port $dc.Port -TimeoutMs 2000).Ok
        } elseif ($dc) {
            $ad = Get-NetAdapter -Name $dc.Adapter -IncludeHidden -ErrorAction SilentlyContinue | Select-Object -First 1
            $script:F.DefaultClientAlive = ($ad -and $ad.Status -eq 'Up')
        }
    }
}

# ----------------------------------------------------------------- policy ---

if (Test-Area 'policy') {
    Write-Section 'Routing policy'

    $blocked = @()
    if ($script:F.ClashSecret) {
        Add-Report 'policy' 'fail-closed selectors' 'SKIP' 'clash_api.secret is set; runtime selector state not read'
    } else {
        $proxies = Get-ClashJson '/proxies'
        if (-not $proxies) {
            Add-Report 'policy' 'fail-closed selectors' 'WARN' 'clash_api unreachable -- policy state unknown'
        } else {
            $names = @($proxies.proxies.PSObject.Properties.Name | Where-Object { $_ -like 'pilot-via-*' })
            if ($names.Count -eq 0) {
                Add-Report 'policy' 'fail-closed selectors' 'INFO' 'none present: on_client_down is `pass` (routes keep dialling a dead underlay)'
            } else {
                $rows = foreach ($n in ($names | Sort-Object)) {
                    $now = $proxies.proxies.$n.now
                    if ($now -eq 'block') { $blocked += ($n -replace '^pilot-via-', '') }
                    [pscustomobject]@{
                        Selector = $n
                        Now      = $now
                        Meaning  = $(if ($now -eq 'block') { 'KILLSWITCH: client down, traffic refused on purpose' } else { 'pass-through' })
                    }
                }
                $rows | Format-Table -AutoSize | Out-String | Write-Host
            }
        }
    }
    $script:F.Blocked = $blocked
    $script:F.DefaultBlocked = ($defaultClient -and ($blocked -contains $defaultClient))

    if ($finalTag) {
        Add-Report 'policy' 'default route' 'INFO' ("route.final = {0} (default egress client: {1})" -f $finalTag, $defaultClient)
    }
    if ($script:F.DefaultBlocked) {
        Add-Report 'policy' 'default egress' 'FAIL' ("{0} is killswitched: everything without a specific rule is refused" -f $defaultClient)
    } elseif ($blocked.Count -gt 0) {
        Add-Report 'policy' 'partial killswitch' 'WARN' ("{0} refused; only routes that target them are affected" -f ($blocked -join ', '))
    }
}

# ---------------------------------------------------------------- clients ---

if (Test-Area 'clients') {
    Write-Section 'Underlay clients'

    if ($clients.Count -eq 0) {
        Add-Report 'clients' 'discovery' 'SKIP' 'no clients found in the generated config'
    }
    $down = @()
    foreach ($c in $clients) {
        $isDefault = ($c.Name -eq $defaultClient)
        $label = $c.Name
        if ($isDefault) { $label = "$($c.Name) (default egress)" }
        # Severity follows consequence, not tidiness: a stopped attach client is
        # the normal state of this machine and its killswitch is the designed
        # response. Only the exit every route ends in is a failure when down.
        $downStatus = 'WARN'
        if ($isDefault) { $downStatus = 'FAIL' }

        if ($c.Role -eq 'proxy') {
            $l = Get-Listener -Port $c.Port
            if (-not $l.Up) {
                $down += $c.Name
                Add-Report 'clients' $label $downStatus ("proxy port {0} has no listener -- the client is not running" -f $c.Port)
            } else {
                $dial = Test-TcpConnect -Address '127.0.0.1' -Port $c.Port -TimeoutMs 2000
                if ($dial.Ok) {
                    Add-Report 'clients' $label 'OK' ("port {0} accepts ({1}, pid {2}, {3}ms)" -f $c.Port, $l.Process, $l.OwnerPid, $dial.Ms)
                } else {
                    $down += $c.Name
                    # A listening socket that will not accept is a different
                    # incident from a missing one, and it has a different fix.
                    Add-Report 'clients' $label $downStatus ("port {0} listens but does not accept ({1}) -- its core stalled, restarting the client is the fix" -f $c.Port, $dial.Reason)
                }
            }
        } else {
            $a = Get-NetAdapter -Name $c.Adapter -IncludeHidden -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $a) {
                $down += $c.Name
                Add-Report 'clients' $label $downStatus ("adapter '{0}' does not exist -- the client has not been started in this session" -f $c.Adapter)
            } elseif ($a.Status -ne 'Up') {
                $down += $c.Name
                $why = 'the tunnel is not connected'
                if ($a.Status -eq 'Disconnected') { $why = 'the client is installed but not connected' }
                if ($a.Status -eq 'Not Present')  { $why = 'the adapter is not instantiated, so the client has not been started' }
                Add-Report 'clients' $label $downStatus ("adapter '{0}' is {1} -- {2}" -f $c.Adapter, $a.Status, $why)
            } else {
                $ip = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($ip) {
                    Add-Report 'clients' $label 'OK' ("adapter '{0}' Up with {1}" -f $c.Adapter, $ip.IPAddress)
                } else {
                    $down += $c.Name
                    Add-Report 'clients' $label $downStatus ("adapter '{0}' Up but has no IPv4 -- handshake not finished" -f $c.Adapter)
                }
            }
        }
    }
    $script:F.DownClients = $down

    # Cross-check the policy flip against what the client actually looks like.
    # A selector left on `block` while the client is back is the guard failing
    # open in the expensive direction: everything stays refused.
    if ($script:F.Blocked) {
        foreach ($b in $script:F.Blocked) {
            if ($down -notcontains $b) {
                Add-Report 'clients' "selector/state mismatch: $b" 'WARN' 'client looks alive but its selector is still on block -- expected to clear within a second or two; if it persists the fail-closed guard is stuck'
                Add-Action "watch pilot-via-$b in the TUI: if it stays on block while the client is up, restart the pilot (task doctor -- -Repair watchdog)"
            }
        }
        foreach ($d in $down) {
            if ($script:F.Blocked -notcontains $d -and $script:F.FailClosed -and $script:F.ClashReachable) {
                Add-Report 'clients' "selector/state mismatch: $d" 'INFO' 'client is down but its selector still passes through -- inside the debounce window, or the guard has not ticked yet'
            }
        }
    }
}

# -------------------------------------------------------------------- dns ---

if (Test-Area 'dns') {
    Write-Section 'DNS'

    # Canary first. sing-box answers UDP:53 for every destination on this box,
    # so "DNS server X is reachable" is fiction unless this probe stays silent.
    $canary = Test-UdpDns -Server '192.0.2.1' -TimeoutMs 1200
    $hijack = $canary.Ok
    if ($hijack) {
        Add-Report 'dns' 'UDP:53 canary' 'INFO' '192.0.2.1 answered -- sing-box hijacks all UDP:53, so per-server reachability below proves nothing about the real path'
    } else {
        Add-Report 'dns' 'UDP:53 canary' 'OK' 'unroutable 192.0.2.1 stays silent -- per-server probes are meaningful'
    }
    $script:F.DnsHijack = $hijack

    $pub = Measure-Resolve -Name 'example.com'
    if ($pub.Ok -and $pub.Ms -lt 2000) {
        Add-Report 'dns' 'system resolver (public)' 'OK' ("example.com in {0}ms" -f $pub.Ms)
    } elseif ($pub.Ok) {
        # The Windows resolver queries every configured server and waits for
        # each one's timeout, so one dead server costs seconds on every lookup.
        Add-Report 'dns' 'system resolver (public)' 'WARN' ("example.com resolved but took {0}ms -- one configured DNS server is not answering" -f $pub.Ms)
    } else {
        Add-Report 'dns' 'system resolver (public)' 'FAIL' ("example.com did not resolve ({0}ms): {1}" -f $pub.Ms, $pub.Err)
    }
    $script:F.DnsPublicOk = $pub.Ok

    # Internal DNS servers come from the generated config, with the client each
    # one rides, so a failure can be attributed instead of guessed.
    if ($eff -and $eff.dns -and $eff.dns.servers) {
        foreach ($s in $eff.dns.servers) {
            $addr = [string]$s.address
            if ($addr -match '^https?://') { continue }
            # detour points at the fail-closed selector when on_client_down is
            # block; the client name is what the rest of the report speaks.
            $via = ([string]$s.detour) -replace '^pilot-via-', ''
            $r   = Test-UdpDns -Server $addr -TimeoutMs 1500
            $note = ''
            if ($via) { $note = " via $via" }
            if ($r.Ok -and -not $hijack) {
                Add-Report 'dns' "internal DNS $addr" 'OK' ("answered in {0}ms{1}" -f $r.Ms, $note)
            } elseif ($r.Ok) {
                Add-Report 'dns' "internal DNS $addr" 'INFO' ("answered in {0}ms{1} -- but the canary fired, so this may be sing-box answering locally" -f $r.Ms, $note)
            } elseif ($via -and $script:F.DownClients -and ($script:F.DownClients -contains $via)) {
                Add-Report 'dns' "internal DNS $addr" 'INFO' ("no answer{0}: expected, that client is down" -f $note)
            } else {
                Add-Report 'dns' "internal DNS $addr" 'WARN' ("no answer in {0}ms{1}" -f $r.Ms, $note)
            }
        }
    }

    # DNS servers left on a disconnected adapter are the classic source of the
    # multi-second resolver hang.
    $stale = @()
    foreach ($row in (Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
        if (-not $row.ServerAddresses -or $row.ServerAddresses.Count -eq 0) { continue }
        $ad = Get-NetAdapter -InterfaceIndex $row.InterfaceIndex -IncludeHidden -ErrorAction SilentlyContinue
        if ($ad -and $ad.Status -ne 'Up') {
            $stale += ("{0} [{1}] -> {2}" -f $row.InterfaceAlias, $ad.Status, ($row.ServerAddresses -join ', '))
        }
    }
    if ($stale.Count -gt 0) {
        Add-Report 'dns' 'DNS on disconnected adapters' 'WARN' ($stale -join '; ')
        Add-Action 'clear DNS on the disconnected adapters (the pilot dnscleanup does this at start; a manual reset is Set-DnsClientServerAddress -ResetServerAddresses)'
    } else {
        Add-Report 'dns' 'DNS on disconnected adapters' 'OK' 'none'
    }

    $nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue)
    if ($nrpt.Count -gt 0) {
        Add-Report 'dns' 'NRPT split-DNS' 'OK' (($nrpt | ForEach-Object { $_.Namespace }) -join ', ')
    } else {
        Add-Report 'dns' 'NRPT split-DNS' 'INFO' 'no NRPT rules (expected only if nrpt.rules is empty in config.yaml)'
    }
}

# ----------------------------------------------------------------- routes ---

if (Test-Area 'routes') {
    Write-Section 'Routes and TUN'

    $defRoutes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric)
    if ($defRoutes.Count -gt 0) {
        $defRoutes | Format-Table -AutoSize | Out-String | Write-Host
    }
    # Ownership is asked semantically -- "where does a public address actually
    # go?" -- and never by testing for the 0.0.0.0/1 + 128.0.0.0/1 pair. With
    # route_exclude_address set, sing-box installs a complement-CIDR set instead
    # (0.0.0.0/3, 32.0.0.0/5, ... on this box), and a detector that hardcoded
    # the /1 shape is exactly what restarted sing-box every five minutes on a
    # false ownership signal (B49/B101). Two targets, because one of them
    # landing in an exclude list would produce the same false negative.
    if ($tunIface) {
        $owners = @()
        foreach ($ip in @('1.1.1.1', '104.16.0.1')) {
            try {
                $r = Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop | Select-Object -First 1
                $owners += [pscustomobject]@{ Ip = $ip; Alias = $r.InterfaceAlias }
            } catch { }
        }
        $viaTun = @($owners | Where-Object { $_.Alias -like "*$tunIface*" })
        if ($owners.Count -eq 0) {
            Add-Report 'routes' 'pilot owns the default path' 'SKIP' 'Find-NetRoute returned nothing for either probe address'
        } elseif ($viaTun.Count -eq $owners.Count) {
            Add-Report 'routes' 'pilot owns the default path' 'OK' ("public addresses route through '{0}'" -f $tunIface)
        } elseif ($viaTun.Count -gt 0) {
            Add-Report 'routes' 'pilot owns the default path' 'WARN' (($owners | ForEach-Object { "$($_.Ip) -> $($_.Alias)" }) -join '; ')
        } else {
            Add-Report 'routes' 'pilot owns the default path' 'FAIL' ("public addresses leave through {0}, not '{1}' -- another client captured the default route and pilot routing rules do not apply" -f (($owners | ForEach-Object { "'" + $_.Alias + "'" }) -join ', '), $tunIface)
            Add-Action 'a competing VPN client owns the default route: turn its TUN mode off (keep its proxy on) and restart the pilot'
        }
    }

    $tunAdapter = $null
    if ($tunIface) {
        $tunAdapter = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
            Where-Object { ("$($_.Name) $($_.InterfaceDescription)") -like "*$tunIface*" } | Select-Object -First 1
    }
    if ($tunIface -and -not $tunAdapter) {
        Add-Report 'routes' 'pilot TUN adapter' 'FAIL' ("'{0}' is not present -- sing-box is not routing" -f $tunIface)
    } elseif ($tunAdapter) {
        $st = if ($tunAdapter.Status -eq 'Up') { 'OK' } else { 'WARN' }
        Add-Report 'routes' 'pilot TUN adapter' $st ("'{0}' is {1}" -f $tunAdapter.Name, $tunAdapter.Status)
    }

    # B133: TCP entering the TUN never completes while UDP through the same TUN
    # keeps working. Everything else stays green, and the symptom names the
    # application ("ssh hangs"), never the tunnel. Both legs dead means the
    # tunnel is simply down -- somebody else's finding, so stay silent there.
    if (-not $Quick -and $tunPeer -and $tunAdapter -and $tunAdapter.Status -eq 'Up') {
        $udpLeg = Test-UdpDns -Server $tunPeer -TimeoutMs 1500
        $tcpLeg = Test-TcpConnect -Address $tunPeer -Port 53 -TimeoutMs 2500
        if ($udpLeg.Ok -and -not $tcpLeg.Ok) {
            $script:F.TunTcpDead = $true
            Add-Report 'routes' 'TUN TCP plane (B133)' 'FAIL' ("UDP to {0}:53 answers in {1}ms but TCP to the same address never connects ({2}) -- every app that dials TCP without a local proxy has no connectivity" -f $tunPeer, $udpLeg.Ms, $tcpLeg.Reason)
            Add-Action ("TUN TCP plane is dead: check the TUN adapter's firewall profile -- Get-NetConnectionProfile (category) + Get-NetFirewallProfile (AllowInboundRules=False = 'block all inbound' shield drops the system stack's redirected SYNs); fix with Set-NetConnectionProfile -InterfaceAlias <tun> -NetworkCategory Private or singbox.tun_stack: mixed; meanwhile point the affected app at the egress bridge (127.0.0.1:{0}) or add its host to singbox.admin_bypass_hosts; see USERGUIDE.md#tun-tcp-dead" -f $PilotPort)
        } elseif ($udpLeg.Ok) {
            Add-Report 'routes' 'TUN TCP plane (B133)' 'OK' ("both legs answer at {0} (udp {1}ms, tcp {2}ms)" -f $tunPeer, $udpLeg.Ms, $tcpLeg.Ms)
        } else {
            Add-Report 'routes' 'TUN TCP plane (B133)' 'SKIP' ("neither leg answers at {0} -- the TUN is down or the address moved; not a plane failure" -f $tunPeer)
        }
    } elseif ($Quick) {
        Add-Report 'routes' 'TUN TCP plane (B133)' 'SKIP' '-Quick'
    }

    # Admin/bootstrap IPs must leave through the physical adapter. When they do
    # not, the SSH session used to fix a broken exit node runs through that same
    # broken exit node.
    if (-not $Quick -and $excludes.Count -gt 0 -and $tunIface) {
        $sample = @($excludes | Where-Object { $_ -like '*/32' } | Select-Object -First 4)
        $hijacked = @()
        foreach ($cidr in $sample) {
            $ip = ($cidr -split '/')[0]
            try {
                $r = Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop | Select-Object -First 1
                if ($r.InterfaceAlias -like "*$tunIface*") { $hijacked += $ip }
            } catch { }
        }
        if ($hijacked.Count -gt 0) {
            Add-Report 'routes' 'bypass hosts leave the TUN' 'FAIL' ("{0} still route through '{1}' -- the exclude list is not applied (rebuild + restart pending?)" -f ($hijacked -join ', '), $tunIface)
            Add-Action 'route_exclude_address is not in effect: restart the pilot so sing-box re-installs its routes'
        } else {
            Add-Report 'routes' 'bypass hosts leave the TUN' 'OK' ("{0} sampled, all via a physical adapter" -f $sample.Count)
        }
    }
}

# ------------------------------------------------------------------- logs ---

if (Test-Area 'logs') {
    Write-Section 'Logs'

    if (Test-Path -LiteralPath $WatchdogLog) {
        $since = (Get-Date).AddHours(-$LogWindowHours)
        $patterns = [ordered]@{
            'ConfigError'                = 'ConfigError|config doctor reported'
            'sing-box restarts'          = 'starting sing-box|sing-box exited'
            'route arbitration'          = 're-assert its routes|route arbitration'
            'underlay listener drops'    = 'listener dropped|proxy_down'
            'TUN TCP plane (B133)'       = 'tun\.tcp_plane|TCP to the same address'
            'fail-closed flips'          = 'fail-closed routing'
            'pilot bridge failed closed' = 'failed closed \(upstream unavailable\)'
            'standby front takeover'     = 'shared front|standby'
        }
        $lines = @(Get-Content -LiteralPath $WatchdogLog -Tail 4000 -ErrorAction SilentlyContinue)
        $rows = foreach ($k in $patterns.Keys) {
            $hits = @($lines | Where-Object { $_ -match $patterns[$k] })
            $last = ''
            if ($hits.Count -gt 0) {
                if ($hits[$hits.Count - 1] -match '(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})') { $last = $Matches[1] }
            }
            [pscustomobject]@{ Signature = $k; Hits = $hits.Count; Last = $last }
        }
        $rows | Format-Table -AutoSize | Out-String | Write-Host

        $arb = ($rows | Where-Object { $_.Signature -eq 'route arbitration' }).Hits
        if ($arb -ge 6) {
            Add-Report 'logs' 'route arbitration' 'WARN' ("{0} actions in the last 4000 lines -- suspected restart loop on a false ownership signal; use scripts\watch-arbitration.ps1 -Follow" -f $arb)
        }
        $cfgErr = ($rows | Where-Object { $_.Signature -eq 'ConfigError' }).Hits
        if ($cfgErr -gt 0) {
            Add-Report 'logs' 'ConfigError' 'WARN' ("{0} occurrence(s) -- sing-box refused to start at least once; read the log around the last one" -f $cfgErr)
        }
        $plane = ($rows | Where-Object { $_.Signature -eq 'TUN TCP plane (B133)' }).Hits
        if ($plane -gt 0) {
            Add-Report 'logs' 'TUN TCP plane history' 'INFO' ("{0} alert(s) recorded in this log" -f $plane)
        }
        # The pilot bridge refusing because its own upstream was unavailable is
        # the event that makes the shared front fall forward to the next leg,
        # and it is the only place that says so in the pilot's own words.
        $bridgeClosed = ($rows | Where-Object { $_.Signature -eq 'pilot bridge failed closed' })
        if ($bridgeClosed.Hits -gt 0) {
            Add-Report 'logs' 'pilot bridge failed closed' 'WARN' ("{0} refusal(s), last at {1} -- sing-box was unreachable from the bridge at those moments; consumers saw seconds of latency or a 502" -f $bridgeClosed.Hits, $bridgeClosed.Last)
            Add-Action 'the pilot bridge refused because its upstream was unavailable: correlate its timestamps with sing-box restarts in the same log before blaming the front'
        }
    } else {
        Add-Report 'logs' 'watchdog.log' 'SKIP' "not found at $WatchdogLog"
    }

    # Windowed on purpose: this log spans months, and an unbounded count turns a
    # long-fixed crash burst into a permanent alarm.
    if ($BridgeLogDir -and $BridgeTaskName) {
        $bridgeLog = Join-Path $BridgeLogDir ($BridgeTaskName + '.log')
    }
    if ($bridgeLog -and (Test-Path -LiteralPath $bridgeLog)) {
        $cutoff = (Get-Date).AddHours(-$LogWindowHours)
        $crash = @()
        $last = ''
        foreach ($line in @(Get-Content -LiteralPath $bridgeLog -Tail 2000 -ErrorAction SilentlyContinue)) {
            if ($line -notmatch 'node bridge exited') { continue }
            if ($line -notmatch '^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})') { continue }
            $ts = [datetime]::MinValue
            if (-not [datetime]::TryParse($Matches[1], [ref]$ts)) { continue }
            $last = $Matches[1]
            if ($ts -gt $cutoff) { $crash += $line }
        }
        if ($crash.Count -ge 3) {
            Add-Report 'logs' 'node bridge exits' 'WARN' ("{0} in the last {1}h -- the durable front keeps dying and being respawned" -f $crash.Count, $LogWindowHours)
        } elseif ($crash.Count -gt 0) {
            Add-Report 'logs' 'node bridge exits' 'INFO' ("{0} in the last {1}h (last at {2})" -f $crash.Count, $LogWindowHours, $last)
        } else {
            Add-Report 'logs' 'node bridge exits' 'OK' ("none in the last {0}h (last ever at {1})" -f $LogWindowHours, $(if ($last) { $last } else { 'never' }))
        }
    }
}

# ------------------------------------------------------------------- host ---

if ((Test-Area 'host') -and -not $Quick) {
    Write-Section 'Host'

    # Abrupt watchdog deaths with no crash log are commit-limit exhaustion,
    # not a pilot bug: the fix is host memory, not code.
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $limitMb = [math]::Round($os.TotalVirtualMemorySize / 1024)
        $freeMb  = [math]::Round($os.FreeVirtualMemory / 1024)
        $usedPct = [math]::Round(100 * ($limitMb - $freeMb) / [math]::Max($limitMb, 1))
        $st = if ($usedPct -ge 92) { 'FAIL' } elseif ($usedPct -ge 85) { 'WARN' } else { 'OK' }
        Add-Report 'host' 'commit charge' $st ("{0}% of the commit limit used ({1} MB free of {2} MB)" -f $usedPct, $freeMb, $limitMb)
        if ($st -ne 'OK') {
            $hogs = Get-Process -ErrorAction SilentlyContinue | Sort-Object -Property WorkingSet64 -Descending |
                Select-Object -First 5 -Property ProcessName, @{ n = 'MB'; e = { [math]::Round($_.WorkingSet64 / 1MB) } }
            Write-Host ('    top memory: ' + (($hogs | ForEach-Object { "$($_.ProcessName) $($_.MB)MB" }) -join ', ')) -ForegroundColor DarkGray
            Add-Action 'host commit is near its limit: an abrupt watchdog death here is the host reclaiming memory, not a pilot crash -- free memory or grow the pagefile'
        }
    } catch {
        Add-Report 'host' 'commit charge' 'SKIP' $_.Exception.Message
    }

    # Sleep debt: this host freezes user threads for seconds at a time, which
    # made a frozen probe report a healthy listener as dropped. Measuring our
    # own overshoot needs no counters.
    $debt = 0
    for ($i = 0; $i -lt 5; $i++) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Milliseconds 200
        $over = [int]$sw.ElapsedMilliseconds - 200
        if ($over -gt $debt) { $debt = $over }
    }
    if ($debt -ge 750) {
        Add-Report 'host' 'scheduling debt' 'WARN' ("a 200ms sleep overshot by {0}ms -- user threads are being frozen; probe verdicts from this window are unreliable (scripts\host-stall-sampler.ps1 records the cause)" -f $debt)
    } else {
        Add-Report 'host' 'scheduling debt' 'OK' ("max overshoot {0}ms over 5 samples" -f $debt)
    }
}

# ---------------------------------------------------------------- verdict ---

Write-Section 'Verdict'

$verdict = 'UNDETERMINED'
$exit    = 3
$probes  = $script:F.Probes
$sharedProbe = $null
if ($probes) { $sharedProbe = $probes['shared'] }
$defaultDown = $false
if ($defaultClient) {
    if ($script:F.DownClients) {
        $defaultDown = ($script:F.DownClients -contains $defaultClient)
    } elseif ($null -ne $script:F.DefaultClientAlive) {
        $defaultDown = (-not $script:F.DefaultClientAlive)
    }
}

if (-not (Test-Area 'chain')) {
    $fails = @($script:Findings | Where-Object { $_.Status -eq 'FAIL' })
    if ($fails.Count -eq 0) { $verdict = 'OK (partial sweep)'; $exit = 0 }
    else { $verdict = 'FAULT (partial sweep)'; $exit = 1 }
    Write-Host ("  {0}: {1} area(s) checked, {2} failing check(s)." -f $verdict, ($Area -join ','), $fails.Count) -ForegroundColor $(if ($exit) { 'Yellow' } else { 'Green' })
} elseif ($sharedProbe -and $sharedProbe.Status -eq 'ok') {
    if ($script:F.TunTcpDead) {
        # Proxied traffic is fine, so every other surface reads healthy. The
        # applications that break are the ones that dial TCP themselves, and
        # their symptom ("ssh hangs") names the application, never the tunnel.
        $verdict = 'PROXY OK, TUN TCP PLANE DEAD'; $exit = 1
        Write-Host '  PROXY OK, TUN TCP PLANE DEAD: everything through the bridge works; everything dialling TCP directly does not.' -ForegroundColor Red
    } else {
        $verdict = 'OK'; $exit = 0
        Write-Host '  OK: the shared front answers and the chain reaches the target.' -ForegroundColor Green
    }
    if ($script:F.Blocked -and $script:F.Blocked.Count -gt 0) {
        Write-Host ("  Note: {0} client(s) killswitched by policy: {1}. Routes that target them are refused; everything else is unaffected." -f $script:F.Blocked.Count, ($script:F.Blocked -join ', ')) -ForegroundColor DarkYellow
        Add-Action ("start {0} to lift their killswitch (routing.on_client_down: block)" -f ($script:F.Blocked -join ', '))
    }
    if ($defaultDown) {
        # A working chain outranks an inference drawn from a file. Say the two
        # disagree instead of picking one and hiding the other.
        Write-Host ("  Inconsistent: the chain answers, yet '{0}', the client the generated config calls the default egress, looks down." -f $defaultClient) -ForegroundColor DarkYellow
        Write-Host '  The topology on disk is stale (a rebuild is pending) or the client moved its port.' -ForegroundColor DarkYellow
        Add-Action ("reconcile the topology: {0} answers traffic but its configured endpoint looks dead -- regenerate the sing-box config or fix the client entry in config.yaml" -f $defaultClient)
    }
} elseif ($defaultDown) {
    # Both legs terminate in the same underlay by design, so its death is the
    # one fault no front can route around.
    if ($script:F.DefaultBlocked) {
        $verdict = 'KILLSWITCH AT THE EXIT'; $exit = 2
        Write-Host ("  KILLSWITCH AT THE EXIT: the default egress client '{0}' is down and routing.on_client_down: block is refusing on purpose." -f $defaultClient) -ForegroundColor Yellow
        Write-Host '  The chain is intact. Nothing here is broken -- start the client and it lifts itself.' -ForegroundColor Yellow
    } else {
        $verdict = 'BROKEN AT THE EXIT'; $exit = 1
        Write-Host ("  BROKEN AT THE EXIT: the default egress client '{0}' is not serving." -f $defaultClient) -ForegroundColor Red
        Write-Host '  Every front ends in it, so no failover can help. This is the documented two-leg limit.' -ForegroundColor Red
    }
    Add-Action ("start the VPN client '{0}' -- it is the exit every route ends in" -f $defaultClient)
} elseif ($sharedProbe -and $sharedProbe.Status -eq 'slow') {
    # Slow is its own class, not a soft outage: everything works and every new
    # connection pays seconds. Reporting it as "down" sends the user to restart
    # a front that is serving; reporting it as "OK" leaves the pain unexplained.
    $verdict = 'DEGRADED: SHARED FRONT SLOW'; $exit = 1
    Write-Host ("  DEGRADED: the shared front answers, but it took {0}ms to establish one CONNECT." -f $sharedProbe.Ms) -ForegroundColor Yellow
    Write-Host '  Nothing is down. Every new connection pays this, so applications look like they are hanging.' -ForegroundColor Yellow
    if ($script:F.PilotListener -and $script:F.PilotListener.Up -and $probes['pilot'] -and $probes['pilot'].Status -eq 'ok') {
        Write-Host ("  The pilot bridge itself answered in {0}ms, so the delay is the front falling forward past it, not the bridge being slow to a single caller." -f $probes['pilot'].Ms) -ForegroundColor DarkYellow
    }
    Add-Action 'shared front latency: compare node.out.log stages (tcp_connect vs connect_reply); a stalled loopback dial is a host freeze (scripts\host-stall-sampler.ps1), a stalled reply is the pilot bridge or its upstream'
} elseif ($sharedProbe -and $sharedProbe.Status -in @('refused', 'timeout')) {
    $verdict = 'NO DURABLE FRONT'; $exit = 1
    Write-Host ("  NO DURABLE FRONT: nothing is serving 127.0.0.1:{0}, the address consumers dial." -f $SharedPort) -ForegroundColor Red
    Write-Host '  Both owners are absent: the node bridge is not listening and the pilot standby has not taken over.' -ForegroundColor Red
    Add-Action 'start the bridge daemon (task doctor -- -Fix), or start the pilot so its standby can claim the shared front'
} elseif ($sharedProbe -and $sharedProbe.Status -eq 'fail-closed') {
    if (-not $script:F.SingBoxListener.Up) {
        $verdict = 'UPSTREAM DOWN'; $exit = 1
        Write-Host '  UPSTREAM DOWN: the front is alive, sing-box is not.' -ForegroundColor Yellow
        if ($script:F.WatchdogAlive) {
            Add-Action 'sing-box is down while the supervisor runs: read bin\watchdog.log for ConfigError, then restart sing-box from the TUI'
        } else {
            Add-Action 'the supervisor is not running: start it with bin\start.ps1 (elevated), or task doctor -- -Repair watchdog'
        }
    } elseif ($script:F.Blocked -and $script:F.Blocked.Count -gt 0) {
        $verdict = 'KILLSWITCH BY POLICY'; $exit = 2
        Write-Host '  KILLSWITCH BY POLICY: the chain is healthy and refusing on purpose.' -ForegroundColor Yellow
        Write-Host ("  Blocked clients: {0}. This is routing.on_client_down: block doing its job, not a fault." -f ($script:F.Blocked -join ', ')) -ForegroundColor Yellow
        Add-Action ("bring {0} up; the selector returns to pass-through within a second of the client reporting Up" -f ($script:F.Blocked -join ', '))
    } else {
        $verdict = 'FAIL-CLOSED, CAUSE UNKNOWN'; $exit = 1
        Write-Host '  FAIL-CLOSED: front and sing-box are up, but the request found no working outbound.' -ForegroundColor Yellow
        Add-Action 'check the exit node health -- sing-box logs the outbound dial failure at the moment of the refusal'
    }
} else {
    $detail = 'no probe result'
    if ($sharedProbe) { $detail = "$($sharedProbe.Status) ($($sharedProbe.Detail))" }
    $verdict = 'UNEXPECTED'; $exit = 3
    Write-Host ("  UNEXPECTED: the shared front answered '{0}'." -f $detail) -ForegroundColor Yellow
        Add-Action 'read watchdog.log and, if configured, the external bridge logs around the failure timestamp'
}

if ($script:F.SharedListener -and $script:F.SharedListener.Up -and $script:F.SharedListener.Process -eq 'watchdog') {
    Write-Host '  Note: the shared address is held by the pilot standby, not the node bridge -- the backup owner is serving,' -ForegroundColor DarkYellow
    Write-Host '  so a pilot restart now takes the consumers address down with it.' -ForegroundColor DarkYellow
}

# -------------------------------------------------------------------- fix ---

if ($Fix) {
    Write-Section 'Fix (ours and reversible only)'

    $task = $script:F.BridgeTask
    if ($task -and $task.State -ne 'Running') {
        Write-Host '  starting the bridge daemon task...'
        try {
            Start-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath
            Write-Host '  started.' -ForegroundColor Green
        } catch {
            Write-Host ("  could not start it: {0}" -f $_.Exception.Message) -ForegroundColor Red
        }
    } elseif ($task) {
        Write-Host '  bridge daemon task already Running.'
    }

    if ($BeaconPort -gt 0 -and -not (Get-Listener -Port $BeaconPort).Up) {
        # The daemon respawns its child on its own tick, but that respawn has
        # failed before, so wait and report instead of assuming.
        Write-Host '  node bridge is not listening; waiting up to 15s for the daemon to respawn it...'
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline -and -not (Get-Listener -Port $BeaconPort).Up) { Start-Sleep -Milliseconds 500 }
        if ((Get-Listener -Port $BeaconPort).Up) {
            Write-Host '  node bridge is back.' -ForegroundColor Green
        } else {
            Write-Host '  the bridge remains down. Check the configured bridge logs or restart its owner.' -ForegroundColor Red
        }
    }

    $dnsBad = @($script:Findings | Where-Object { $_.Area -eq 'dns' -and $_.Status -in @('WARN', 'FAIL') })
    if ($dnsBad.Count -gt 0) {
        try {
            Clear-DnsClientCache -ErrorAction Stop
            Write-Host '  DNS client cache flushed.' -ForegroundColor Green
        } catch {
            Write-Host ("  could not flush the DNS cache: {0}" -f $_.Exception.Message) -ForegroundColor DarkYellow
        }
    }

    Write-Host '  not attempted here (needs a decision or elevation): starting a VPN client, restarting the pilot,'
    Write-Host '  restarting sing-box, touching adapters. Use -Repair <target> to run one of those by name.'
}

# ----------------------------------------------------------------- repair ---

foreach ($target in $Repair) {
    Write-Section "Repair: $target"
    switch ($target) {
        'bridge' {
            if (-not $BridgeTaskName -or -not $BridgeTaskPath -or -not $BridgeDaemonctl -or
                -not (Test-Path -LiteralPath $BridgeDaemonctl -PathType Leaf)) {
                Write-Host '  bridge repair needs the doctor_bridge_* site settings and an existing daemonctl script.' -ForegroundColor Red
                break
            }
            $t = Get-ScheduledTask -TaskName $BridgeTaskName -TaskPath $BridgeTaskPath -ErrorAction SilentlyContinue
            if (-not $t) {
                Write-Host '  the bridge daemon task is not registered; nothing to restart.' -ForegroundColor Red
            } else {
                # daemonctl owns the child process; Start-ScheduledTask alone
                # re-adopts the old node instead of picking up new arguments.
                Write-Host '  restarting through daemonctl (it owns the child process)...'
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $BridgeDaemonctl restart $BridgeTaskName
                Write-Host ("  exit {0}" -f $LASTEXITCODE)
            }
        }
        'watchdog' {
            $runner = Join-Path $PSScriptRoot 'restart.ps1'
            Write-Host '  running scripts\restart.ps1 (graceful stop, then start; one UAC prompt).'
            Write-Host '  if this session is already elevated, the TUI takes over this console.' -ForegroundColor DarkYellow
            & $runner
        }
        'karing-tun' {
            $runner = Join-Path $PSScriptRoot 'recover-karing-tun.ps1'
            Write-Host '  running scripts\recover-karing-tun.ps1 (needs an elevated session; it refuses while the pilot runs).'
            & $runner
        }
        'openvpn' {
            $runner = Join-Path $PSScriptRoot 'dev-recover-openvpn.ps1'
            Write-Host '  running scripts\dev-recover-openvpn.ps1 (self-elevating; adapter and service cycle).'
            & $runner -NoPause
        }
        'dns-cache' {
            try {
                Clear-DnsClientCache -ErrorAction Stop
                Write-Host '  DNS client cache flushed.' -ForegroundColor Green
            } catch {
                Write-Host ("  failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
            }
        }
    }
}

# ----------------------------------------------------------------- escape ---

if ($Escape) {
    Write-Section 'Escape hatch (bypasses pilot routing policy)'
    $found = 0
    foreach ($p in $EscapePorts) {
        if ((Get-Listener -Port $p).Up -and (Invoke-ConnectProbe -Port $p).Status -eq 'ok') { $found = $p; break }
    }
    if ($found -gt 0) {
        Write-Host ("  a direct HTTP proxy on the underlay client answers on port {0}." -f $found) -ForegroundColor Green
        Write-Host '  paste this into the shell that needs its internet back:'
        Write-Host ''
        Write-Host ("      `$env:HTTPS_PROXY = 'http://127.0.0.1:{0}'; `$env:HTTP_PROXY = `$env:HTTPS_PROXY" -f $found)
        Write-Host ''
        Write-Host '  it skips sing-box entirely: split rules (corporate domains through the corporate tunnel,'
        Write-Host '  direct exceptions) do NOT apply. Unset it once the chain is healthy again.' -ForegroundColor DarkYellow
    } else {
        Write-Host '  no working bypass found: the underlay client itself is not serving HTTP CONNECT.' -ForegroundColor Red
    }
}

# ---------------------------------------------------------------- summary ---

$counts = @{}
foreach ($s in @('OK', 'WARN', 'FAIL', 'INFO', 'SKIP')) {
    $counts[$s] = @($script:Findings | Where-Object { $_.Status -eq $s }).Count
}

$bad = @($script:Findings | Where-Object { $_.Status -in @('FAIL', 'WARN') })
if ($bad.Count -gt 0) {
    Write-Section 'Findings that are not OK'
    $bad | Format-Table -AutoSize Area, Status, Check, Detail | Out-String -Width 200 | Write-Host
}

if ($script:Actions.Count -gt 0) {
    Write-Section 'Next'
    $i = 1
    foreach ($a in $script:Actions) { Write-Host ("  {0}. {1}" -f $i, $a); $i++ }
}

Write-Section 'Summary'
Write-Host ("  verdict: {0}" -f $verdict) -ForegroundColor $(if ($exit -eq 0) { 'Green' } elseif ($exit -eq 2) { 'Yellow' } else { 'Red' })
Write-Host ("  checks : OK={0} WARN={1} FAIL={2} INFO={3} SKIP={4}" -f $counts['OK'], $counts['WARN'], $counts['FAIL'], $counts['INFO'], $counts['SKIP'])
Write-Host '  deeper : scripts\watch-arbitration.ps1 -Follow | scripts\host-stall-sampler.ps1 | scripts\karing-flap-recorder.ps1'

if ($Json) {
    Write-Section 'JSON'
    [pscustomobject]@{
        verdict   = $verdict
        exit      = $exit
        ports     = [pscustomobject]@{ shared = $SharedPort; beacon = $BeaconPort; pilot = $PilotPort; singbox = $SingBoxPort }
        default   = $defaultClient
        blocked   = @($script:F.Blocked)
        downClients = @($script:F.DownClients)
        # .ToArray(): a generic List nested inside an array makes PS 5.1's
        # ConvertTo-Json fail with "Argument types do not match".
        findings  = $script:Findings.ToArray()
        actions   = $script:Actions.ToArray()
    } | ConvertTo-Json -Depth 5 | Write-Host
}

Write-Host ''
exit $exit
