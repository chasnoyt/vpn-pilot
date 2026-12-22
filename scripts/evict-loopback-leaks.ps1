#Requires -Version 5.1
<#
.SYNOPSIS
  Closes application connections that bypass the pilot through an underlay's
  loopback proxy port.

.DESCRIPTION
  127.0.0.1 is never routed, so sing-box TUN cannot see a process that dials an
  underlay's local proxy port, and Windows Firewall cannot filter it either --
  see internal/leakwatch for the full argument. leakwatch reports those
  connections; this script is the manual one-shot that closes them.

  Turning the system proxy off does not help: an application that already holds
  the address keeps its sockets open, and long-lived ones (websockets, HTTP/2)
  never expire on their own. The only way to evict such a client without killing
  it is to delete the TCB of each connection, which is what iphlpapi!SetTcpEntry
  with MIB_TCP_STATE_DELETE_TCB does.

  Read-only by default: it prints what it would close. -Apply does the closing
  and needs an elevated shell.

  Scope, deliberately narrow:
    * only connections whose REMOTE port is an underlay door (the client side);
      the underlay's own listening socket is never touched;
    * only IPv4 (SetTcpEntry has no IPv6 counterpart);
    * pilot processes and -ExcludeProcess names are skipped -- the dev failover
      bridge dials Karing on purpose (leakwatch.known_bypass says so).

  After a successful eviction the application reconnects. Where it reconnects to
  depends on the system proxy: with WinINET proxy off (the normal state) the new
  connection goes through the TUN and obeys routing rules, which is the point.
  While something still publishes the underlay port as the system proxy, the
  client will come straight back -- fix the proxy setting first, or this turns
  into a loop.

.PARAMETER Port
  Underlay port(s) to treat as doors. Default: every port in bin/ports.json
  under underlay_ports.

.PARAMETER Apply
  Actually close the connections. Requires elevation. Without it the script
  only reports.

.PARAMETER ExcludeProcess
  Process names (no .exe) that are allowed to hold the door open.
    Default: node (external bridge last-resort leg).

.EXAMPLE
  .\scripts\evict-loopback-leaks.ps1
.EXAMPLE
  .\scripts\evict-loopback-leaks.ps1 -Apply
.EXAMPLE
  .\scripts\evict-loopback-leaks.ps1 -Port 3167 -Apply
#>
[CmdletBinding()]
param(
    [int[]]$Port,
    [switch]$Apply,
    [string[]]$ExcludeProcess = @('node')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = Split-Path -Parent $ScriptDir
$PortsFile = Join-Path $RepoRoot 'bin\ports.json'

# Processes that ARE the pilot: their connections to an underlay port are the
# supervised path, not a bypass.
$PilotProcesses = @('sing-box', 'watchdog')

function Get-UnderlayPorts {
    if ($Port -and $Port.Count -gt 0) { return @($Port | Sort-Object -Unique) }
    if (-not (Test-Path -LiteralPath $PortsFile)) {
        throw "no -Port given and $PortsFile is missing -- pass -Port explicitly"
    }
    $doc = Get-Content -LiteralPath $PortsFile -Raw | ConvertFrom-Json
    $ports = @()
    foreach ($p in $doc.underlay_ports) { if ($p.port) { $ports += [int]$p.port } }
    if ($ports.Count -eq 0) { throw "no underlay_ports in $PortsFile -- pass -Port explicitly" }
    return @($ports | Sort-Object -Unique)
}

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-LeakRows {
    param([int[]]$Doors)
    $rows = @()
    $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
    foreach ($c in $conns) {
        if ($Doors -notcontains [int]$c.RemotePort) { continue }
        $remote = [string]$c.RemoteAddress
        if ($remote -ne '127.0.0.1' -and $remote -ne '::1') { continue }
        $name = '?'
        try { $name = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).ProcessName } catch { }
        if ($PilotProcesses -contains $name) { continue }
        $skip = $false
        foreach ($x in $ExcludeProcess) { if ($name -ieq $x) { $skip = $true } }
        $rows += [pscustomobject]@{
            Process  = $name
            PID      = [int]$c.OwningProcess
            Local    = "$($c.LocalAddress):$($c.LocalPort)"
            Remote   = "${remote}:$($c.RemotePort)"
            IPv4     = ($remote -eq '127.0.0.1')
            Excluded = $skip
            _laddr   = [string]$c.LocalAddress
            _lport   = [int]$c.LocalPort
            _raddr   = $remote
            _rport   = [int]$c.RemotePort
        }
    }
    return $rows
}

function Initialize-Closer {
    if (-not ('VpnPilot.TcpCloser' -as [type])) {
        Add-Type -Namespace 'VpnPilot' -Name 'TcpCloser' -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct MIB_TCPROW {
    public uint dwState;
    public uint dwLocalAddr;
    public uint dwLocalPort;
    public uint dwRemoteAddr;
    public uint dwRemotePort;
}

[DllImport("iphlpapi.dll", SetLastError = true)]
private static extern int SetTcpEntry(ref MIB_TCPROW row);

// Ports travel in network byte order inside the low 16 bits; addresses are the
// inet_addr() layout (first octet in the low byte).
public static int CloseConnection(string localAddr, int localPort, string remoteAddr, int remotePort) {
    MIB_TCPROW row = new MIB_TCPROW();
    row.dwState = 12; // MIB_TCP_STATE_DELETE_TCB
    row.dwLocalAddr = ToAddr(localAddr);
    row.dwLocalPort = ToPort(localPort);
    row.dwRemoteAddr = ToAddr(remoteAddr);
    row.dwRemotePort = ToPort(remotePort);
    return SetTcpEntry(ref row);
}

private static uint ToAddr(string s) {
    string[] parts = s.Split('.');
    if (parts.Length != 4) { throw new ArgumentException("IPv4 expected: " + s); }
    uint v = 0;
    for (int i = 3; i >= 0; i--) { v = (v << 8) | uint.Parse(parts[i]); }
    return v;
}

private static uint ToPort(int p) {
    return (uint)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));
}
'@
    }
}

function Format-CloseResult {
    param([int]$Code)
    switch ($Code) {
        0     { 'closed' }
        5     { 'ERROR_ACCESS_DENIED (run elevated)' }
        87    { 'ERROR_INVALID_PARAMETER (row already gone?)' }
        default { "error $Code" }
    }
}

# ---- main -------------------------------------------------------------

$doors = Get-UnderlayPorts
Write-Host ""
Write-Host ("=== loopback doors: {0} ===" -f ($doors -join ', ')) -ForegroundColor Cyan

$rows = Get-LeakRows -Doors $doors
if ($rows.Count -eq 0) {
    Write-Host "no application holds an underlay door -- nothing to evict" -ForegroundColor Green
    Write-Host ""
    return
}

$rows | Sort-Object Process, _lport |
    Format-Table Process, PID, Local, Remote, Excluded -AutoSize | Out-String -Width 120 | Write-Host

$targets = @($rows | Where-Object { -not $_.Excluded })
$skipped = @($rows | Where-Object { $_.Excluded })
if ($skipped.Count -gt 0) {
    Write-Host ("{0} connection(s) left alone by -ExcludeProcess" -f $skipped.Count) -ForegroundColor DarkGray
}

$v6 = @($targets | Where-Object { -not $_.IPv4 })
if ($v6.Count -gt 0) {
    Write-Host ("{0} IPv6 connection(s) cannot be closed: SetTcpEntry is IPv4-only" -f $v6.Count) -ForegroundColor Yellow
}
$targets = @($targets | Where-Object { $_.IPv4 })

if ($targets.Count -eq 0) {
    Write-Host "nothing to close" -ForegroundColor Green
    Write-Host ""
    return
}

if (-not $Apply) {
    Write-Host ""
    Write-Host ("dry run: {0} connection(s) would be closed. Re-run elevated with -Apply." -f $targets.Count) -ForegroundColor Yellow
    Write-Host "the owning applications stay alive and reconnect; in-flight requests on those sockets fail." -ForegroundColor DarkGray
    Write-Host ""
    return
}

if (-not (Test-Elevated)) {
    Write-Host "-Apply needs an elevated shell (SetTcpEntry returns ERROR_ACCESS_DENIED otherwise)" -ForegroundColor Red
    exit 1
}

Initialize-Closer
Write-Host ""
Write-Host "=== closing ===" -ForegroundColor Cyan
$closed = 0
foreach ($t in $targets) {
    $code = -1
    try {
        $code = [VpnPilot.TcpCloser]::CloseConnection($t._laddr, $t._lport, $t._raddr, $t._rport)
    } catch {
        Write-Host ("  {0,-12} {1} -> {2}  EXCEPTION {3}" -f $t.Process, $t.Local, $t.Remote, $_.Exception.Message) -ForegroundColor Red
        continue
    }
    $verdict = Format-CloseResult -Code $code
    $color = if ($code -eq 0) { 'Green' } else { 'Yellow' }
    if ($code -eq 0) { $closed++ }
    Write-Host ("  {0,-12} {1} -> {2}  {3}" -f $t.Process, $t.Local, $t.Remote, $verdict) -ForegroundColor $color
}

Start-Sleep -Milliseconds 500
$left = @(Get-LeakRows -Doors $doors | Where-Object { -not $_.Excluded })
Write-Host ""
Write-Host ("closed {0}/{1}; {2} connection(s) still on the doors" -f $closed, $targets.Count, $left.Count)
if ($left.Count -gt 0) {
    Write-Host "if the count does not fall, the underlay port is still published as the system proxy --" -ForegroundColor Yellow
    Write-Host "check HKCU Internet Settings ProxyEnable/ProxyServer before retrying." -ForegroundColor Yellow
}
Write-Host ""
