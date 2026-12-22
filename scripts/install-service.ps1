#requires -RunAsAdministrator
<#
.SYNOPSIS
Registers singbox-watchdog as a Windows service using nssm.

.DESCRIPTION
The service runs as LocalSystem and executes whatever its config names
(sing-box, run_by: master / cli client binaries). A config or binary that a
non-administrator can change is therefore a path to SYSTEM (B118). Before
registering anything this script:

  1. resolves every path to an absolute one;
  2. with -SecureAcl, locks the install root down to SYSTEM + Administrators
     (full control) and Users (read & execute), owner Administrators;
  3. runs `watchdog.exe check --config <cfg> --service`, the same trust check
     the service repeats at every start as LocalSystem, and refuses to install
     when it reports anything.

Every nssm call is checked; a failed step stops the install.

Recommended layout: unpack the release archive into
C:\Program Files\vpn-pilot (admin-only by default) and point the service at
it. -SecureAcl refuses to touch a git working tree: locking a source checkout
would break normal, non-elevated editing of it.

.PARAMETER BinaryPath
Path to watchdog.exe.

.PARAMETER ConfigPath
Path to the YAML config passed to --config.

.PARAMETER WorkingDir
Working directory for the service process. Also where the log file lands
unless an absolute path is set in config.yaml.

.PARAMETER ServiceName
Service name. Default: singbox-watchdog.

.PARAMETER SecureAcl
Apply the admin-only ACL described above to the install root (the folder
above bin\), and to the config's and working directory's folders when they
live outside it.
#>
param(
    [Parameter(Mandatory = $true)] [string] $BinaryPath,
    [Parameter(Mandatory = $true)] [string] $ConfigPath,
    [Parameter(Mandatory = $true)] [string] $WorkingDir,
    [string] $ServiceName = 'singbox-watchdog',
    [switch] $SecureAcl
)

$ErrorActionPreference = 'Stop'

$nssm = Get-Command nssm.exe -ErrorAction SilentlyContinue
if (-not $nssm) {
    throw "nssm.exe not on PATH. Install from https://nssm.cc/ or vendor it next to this script."
}

function Resolve-Absolute([string] $Path, [string] $What) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "$What not found: $Path" }
    return [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Path).Path)
}

$BinaryPath = Resolve-Absolute $BinaryPath 'BinaryPath'
$ConfigPath = Resolve-Absolute $ConfigPath 'ConfigPath'
$WorkingDir = Resolve-Absolute $WorkingDir 'WorkingDir'

# Runs one nssm verb and stops the install when it fails. nssm reports
# errors through its exit code; ignoring it used to leave half-configured
# services behind.
function Invoke-Nssm {
    & $nssm.Source @args
    if ($LASTEXITCODE -ne 0) {
        throw "nssm $($args -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Test-InGitTree([string] $Dir) {
    for ($d = $Dir; $d; $d = Split-Path -Parent $d) {
        if (Test-Path -LiteralPath (Join-Path $d '.git')) { return $true }
    }
    return $false
}

# Admin-only ACL for one directory tree: every child is reset to inherit,
# the root gets a protected DACL (SYSTEM + Administrators full, Users read &
# execute) and Administrators become the owner throughout. SIDs, not names,
# so it works on localized Windows.
function Set-AdminOnlyAcl([string] $Dir) {
    if ([System.IO.Path]::GetPathRoot($Dir).TrimEnd('\') -eq $Dir.TrimEnd('\')) {
        throw "Refusing to change the ACL of a drive root: $Dir"
    }
    if (Test-InGitTree $Dir) {
        throw "Refusing -SecureAcl on $Dir`: it is inside a git working tree. Unpack the release archive into e.g. C:\Program Files\vpn-pilot and install from there."
    }
    Write-Host "Locking down $Dir (SYSTEM + Administrators full control, Users read & execute)"
    $steps = @(
        @($Dir, '/reset', '/T', '/C', '/Q'),
        @($Dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX', '/C', '/Q'),
        @($Dir, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q')
    )
    foreach ($a in $steps) {
        & icacls.exe @a | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls $($a -join ' ') failed with exit code $LASTEXITCODE" }
    }
}

if ($SecureAcl) {
    $binDir = Split-Path -Parent $BinaryPath
    $root = if ((Split-Path -Leaf $binDir) -ieq 'bin') { Split-Path -Parent $binDir } else { $binDir }
    $roots = [System.Collections.Generic.List[string]]::new()
    $roots.Add($root)
    foreach ($extra in @((Split-Path -Parent $ConfigPath), $WorkingDir)) {
        $inside = $false
        foreach ($r in $roots) {
            if ($extra.TrimEnd('\').StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or $extra.TrimEnd('\') -ieq $r.TrimEnd('\')) { $inside = $true }
        }
        if (-not $inside) { $roots.Add($extra) }
    }
    foreach ($r in $roots) { Set-AdminOnlyAcl $r }
}

# The same trust check the service runs at every start as LocalSystem. It also
# covers sing-box and every run_by: master / cli client binary from the config,
# and the directories above all of them.
Write-Host "Checking the service trust boundary"
& $BinaryPath check --config $ConfigPath --service
if ($LASTEXITCODE -ne 0) {
    throw "watchdog check --service failed (exit $LASTEXITCODE): see the ERROR lines above. Nothing was installed. Fix the listed permissions (or rerun with -SecureAcl from an unpacked release) and try again."
}

# Remove an existing service with the same name, if any.
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Stopping and removing existing service $ServiceName"
    if ($existing.Status -ne 'Stopped') {
        Invoke-Nssm stop $ServiceName confirm
    }
    Invoke-Nssm remove $ServiceName confirm
}

Write-Host "Installing service $ServiceName"
Invoke-Nssm install $ServiceName $BinaryPath --headless --config $ConfigPath
Invoke-Nssm set $ServiceName AppDirectory $WorkingDir
Invoke-Nssm set $ServiceName Start SERVICE_AUTO_START
Invoke-Nssm set $ServiceName AppStdout (Join-Path $WorkingDir 'watchdog.stdout.log')
Invoke-Nssm set $ServiceName AppStderr (Join-Path $WorkingDir 'watchdog.stderr.log')
# Restart policy: watchdog handles sing-box restarts itself, so nssm only has to
# bring watchdog back when watchdog itself dies.
#
# What these three lines actually do (nssm.cc/usage), because an earlier comment
# here promised "3 attempts" that nssm never implemented:
#   AppExit Default Restart - restart on ANY exit, with NO attempt limit.
#   AppRestartDelay 5000    - wait 5s before each restart.
#   AppThrottle 5000        - an exit sooner than 5s after start counts as a
#                             failed start; nssm then backs off with a growing
#                             delay, but still never gives up.
# So this is "restart forever, throttled" - self-healing, and a crash loop as
# LocalSystem has no ceiling. That is a deliberate choice for a supervisor whose
# whole job is staying up, not an accident. A service that refuses to start on
# the trust check (B118) therefore retries with back-off until the permissions
# are fixed; each attempt writes the reason to watchdog.stderr.log.
#
# If a ceiling is wanted, nssm has no attempt counter - the cap has to come
# from the SCM instead: let nssm exit with the app and hand the failure to
# Windows recovery actions:
#   & nssm set $ServiceName AppExit Default Exit
#   & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000
#   & sc.exe failureflag $ServiceName 1
# Untested here (this repo runs interactively, not as a service), so it stays
# documented rather than shipped.
Invoke-Nssm set $ServiceName AppThrottle 5000
Invoke-Nssm set $ServiceName AppExit Default Restart
Invoke-Nssm set $ServiceName AppRestartDelay 5000

Write-Host "Starting $ServiceName"
Invoke-Nssm start $ServiceName
Write-Host "Done. Tail logs: Get-Content '$WorkingDir\watchdog.stdout.log' -Wait"
