#Requires -Version 5.1
<#
.SYNOPSIS
  One-shot recovery for the OpenVPN underlay when it goes zombie (adapter Up,
  ICMP works, TCP does not). Self-elevates via UAC.

.DESCRIPTION
  Triggered when internal names stop resolving through the tunnel and the
  internal DNS server stops answering, while the adapter still claims to be up.

  Sequence:
    1. Disable-NetAdapter on the TAP adapter
    2. Stop-Service OpenVPNService, then kill the orphan openvpn.exe
    3. Enable-NetAdapter
    4. Start-Service OpenVPNService (re-handshakes via the active profile)
    5. Wait, then probe with a real DNS exchange

  Does NOT touch the watchdog or sing-box -- those keep running.

  Two fixes over the original version, both from documented bugs:
    * B13.5 -- `Stop-Service OpenVPNService` does not kill the child
      `openvpn.exe` started through the GUI, so the old session survived the
      "restart" and the recovery silently did nothing.
    * the probe was `Test-NetConnection <dns> -Port 53`, a TCP check against a
      UDP service: it answers for a DNS server that cannot resolve anything
      (B16's original misdiagnosis). It is now an RFC-1035 UDP exchange.

.PARAMETER Adapter
  TAP adapter name.

.PARAMETER DnsServer
  Internal DNS server to probe after the reconnect. Default: corp_dns_server from the site
  pack (scripts\lib\site.ps1).

.PARAMETER TestName
  Internal name that must resolve through the tunnel. Default: corp_test_name from the site pack.

.PARAMETER NoPause
  Do not wait for a keypress at the end. Required when another script runs
  this one (scripts\doctor.ps1 -Repair openvpn), because a blocking ReadKey in
  a non-interactive host either hangs or throws.
#>
[CmdletBinding()]
param(
    [string]$Adapter   = 'OpenVPN TAP-Windows6',
    [string]$DnsServer,
    [string]$TestName,
    [switch]$NoPause
)

# The resolver and the name to ask it are this installation's, not the repo's.
. (Join-Path $PSScriptRoot 'lib\site.ps1')
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $DnsServer) { $DnsServer = [string](Get-PilotSiteValue -RepoRoot $repoRoot -Key 'corp_dns_server') }
if (-not $TestName)  { $TestName  = [string](Get-PilotSiteValue -RepoRoot $repoRoot -Key 'corp_test_name') }
if (-not $DnsServer -or -not $TestName) {
    Write-Host "[openvpn] pass -DnsServer and -TestName, or set corp_dns_server / corp_test_name in $(Get-PilotSiteFile $repoRoot)" -ForegroundColor Red
    exit 2
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-Host 'self-elevating via UAC...' -ForegroundColor Yellow
    $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$($MyInvocation.MyCommand.Path)`"",
              '-Adapter', "`"$Adapter`"", '-DnsServer', "`"$DnsServer`"", '-TestName', "`"$TestName`"")
    if ($NoPause) { $argv += '-NoPause' }
    Start-Process powershell.exe -ArgumentList $argv -Verb RunAs
    exit
}

# A real DNS query. A TCP connect to port 53 proves a socket exists, not that
# the resolver behind it works, and that distinction cost days once already.
function Test-UdpDns {
    param([string]$Server, [string]$Name, [int]$TimeoutMs = 2000)
    $sw  = [Diagnostics.Stopwatch]::StartNew()
    $udp = New-Object Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($Server, 53)
        $id  = Get-Random -Minimum 1 -Maximum 65535
        $out = New-Object System.Collections.Generic.List[byte]
        $out.Add([byte]($id -shr 8)); $out.Add([byte]($id -band 0xFF))
        $out.AddRange([byte[]](0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        foreach ($label in $Name.Split('.')) {
            if (-not $label) { continue }
            $b = [Text.Encoding]::ASCII.GetBytes($label)
            $out.Add([byte]$b.Length); $out.AddRange($b)
        }
        $out.Add(0)
        $out.AddRange([byte[]](0x00, 0x01, 0x00, 0x01))
        $q = $out.ToArray()
        [void]$udp.Send($q, $q.Length)
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        $r  = $udp.Receive([ref]$ep)
        return [pscustomobject]@{ Ok = ($r.Length -gt 0); Ms = [int]$sw.ElapsedMilliseconds; Err = '' }
    } catch {
        return [pscustomobject]@{ Ok = $false; Ms = [int]$sw.ElapsedMilliseconds; Err = $_.Exception.Message }
    } finally {
        $udp.Close()
    }
}

Write-Host '=== OpenVPN underlay recovery -- admin context ===' -ForegroundColor Cyan

Write-Host "1. Disable-NetAdapter $Adapter"
Disable-NetAdapter -Name $Adapter -IncludeHidden -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host '2. Stop-Service OpenVPNService (+ orphan openvpn.exe)'
Stop-Service OpenVPNService            -Force -ErrorAction SilentlyContinue
Stop-Service OpenVPNServiceInteractive -Force -ErrorAction SilentlyContinue
# B13.5: a GUI-started openvpn.exe is not bound to the service handle and
# survives the service stop, keeping the old session alive.
$orphans = @(Get-Process -Name 'openvpn' -ErrorAction SilentlyContinue)
foreach ($p in $orphans) {
    Write-Host ("   killing orphan openvpn.exe pid {0}" -f $p.Id)
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}
if ($orphans.Count -eq 0) { Write-Host '   no orphan openvpn.exe' }
Start-Sleep -Seconds 2

Write-Host "3. Enable-NetAdapter $Adapter"
Enable-NetAdapter -Name $Adapter -IncludeHidden -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Host '4. Start-Service OpenVPNService'
Start-Service OpenVPNService            -ErrorAction SilentlyContinue
Start-Service OpenVPNServiceInteractive -ErrorAction SilentlyContinue

Write-Host '5. Waiting 8 sec for the handshake...'
Start-Sleep -Seconds 8

Write-Host '=== Probe ==='
$a = Get-NetAdapter -Name $Adapter -IncludeHidden -ErrorAction SilentlyContinue
if ($a) { Write-Host ("adapter {0}: {1}" -f $Adapter, $a.Status) }

$dns = Test-UdpDns -Server $DnsServer -Name $TestName
if ($dns.Ok) {
    Write-Host ("DNS {0} answered for {1} in {2}ms" -f $DnsServer, $TestName, $dns.Ms) -ForegroundColor Green
} else {
    Write-Host ("DNS {0} did not answer in {1}ms: {2}" -f $DnsServer, $dns.Ms, $dns.Err) -ForegroundColor Red
}

try {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $null = Resolve-DnsName $TestName -DnsOnly -ErrorAction Stop
    Write-Host ("Resolve {0} OK in {1}ms" -f $TestName, $sw.ElapsedMilliseconds) -ForegroundColor Green
} catch {
    Write-Host ("Resolve FAIL: {0}" -f $_.Exception.Message) -ForegroundColor Red
}

if (-not $NoPause) {
    Write-Host ''
    Write-Host 'Press any key to close...'
    $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}
