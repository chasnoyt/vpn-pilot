<#
.SYNOPSIS
Verifies a release archive from the unpacked archive itself, not from the
working tree (B128).

.DESCRIPTION
Runs on a disposable machine -- the release workflow's Windows runner, or a
VM. Steps, each of which must pass:

  1. integrity: the zip matches SHA256SUMS.txt (when -Sums is given); after
     unpacking, every file matches the archive's own SHA256SUMS.txt and the
     file set is exactly that list -- no config.yaml, logs or backups;
  2. identity: `watchdog version` reports RELEASE.json's version and Go
     toolchain;
  3. config generation: `watchdog init` writes a default config that loads;
  4. doctor: `watchdog check` on it reports no ERROR;
  5. run as Administrator: headless start, sing-box answers on its Clash API
     (127.0.0.1:9090) and its TUN adapter is up;
  6. doctor again, against the running stack;
  7. graceful stop: `watchdog stop --pid` exits 0, the watchdog exits with
     code 0, its sing-box is gone and the TUN adapter is not left up;
  8. a second start and stop, which must behave the same.

It refuses to run while any watchdog.exe or sing-box.exe is running: the
watchdog's singleton would kill a live instance, i.e. this machine's VPN.

.PARAMETER Archive
The release zip.

.PARAMETER Sums
The release's outer SHA256SUMS.txt. Optional but recommended.

.PARAMETER WorkDir
Where to unpack. Default: a fresh folder under %TEMP%.

.PARAMETER LogDir
Where to copy watchdog logs and the effective sing-box config at the end
(for CI artifacts). Optional.

.PARAMETER ReadyTimeoutSec
How long to wait for sing-box after each start. Default 120.

.PARAMETER Keep
Keep the unpacked folder afterwards.

.PARAMETER StaticOnly
Run steps 1-4 only (integrity, identity, init, doctor). None of them starts a
watchdog, so this is safe on a machine whose VPN is a live watchdog; the
run / stop / restart steps need a disposable machine.
#>
param(
    [Parameter(Mandatory = $true)] [string] $Archive,
    [string] $Sums = '',
    [string] $WorkDir = '',
    [string] $LogDir = '',
    [int] $ReadyTimeoutSec = 120,
    [switch] $Keep,
    [switch] $StaticOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:failures = 0
function Pass([string] $What) { Write-Host "[smoke] PASS  $What" -ForegroundColor Green }
function Fail([string] $What) { Write-Host "[smoke] FAIL  $What" -ForegroundColor Red; $script:failures++ }
function Check([bool] $Ok, [string] $What) { if ($Ok) { Pass $What } else { Fail $What } }

$Archive = (Resolve-Path -LiteralPath $Archive).Path

# ---- 0. never on a machine with a live watchdog ---------------------------
$live = @(Get-Process -Name watchdog, sing-box -ErrorAction SilentlyContinue)
if ($live.Count -gt 0 -and -not $StaticOnly) {
    throw "Refusing to run: $($live.Count) watchdog/sing-box process(es) are running ($(($live | ForEach-Object { "$($_.Name)#$($_.Id)" }) -join ', ')). The watchdog under test would kill them (singleton) and take this machine's VPN down. Run on a CI runner or a VM, or stop the live instance first with scripts\stop-watchdog.ps1."
}

# ---- 1. integrity -----------------------------------------------------------
if ($Sums) {
    $line = Get-Content -LiteralPath $Sums | Where-Object { $_ -match ('\s' + [regex]::Escape((Split-Path -Leaf $Archive)) + '$') } | Select-Object -First 1
    if (-not $line) { Fail "SHA256SUMS.txt has no entry for $(Split-Path -Leaf $Archive)" }
    else {
        $want = ($line -split '\s+')[0].ToLowerInvariant()
        $have = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
        Check ($want -eq $have) "archive SHA-256 matches SHA256SUMS.txt ($have)"
    }
}

if (-not $WorkDir) { $WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ('vpn-pilot-smoke-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
Expand-Archive -LiteralPath $Archive -DestinationPath $WorkDir -Force
$roots = @(Get-ChildItem -LiteralPath $WorkDir -Directory)
if ($roots.Count -ne 1) { throw "archive must hold exactly one top-level folder, found $($roots.Count)" }
$root = $roots[0].FullName
Write-Host "[smoke] unpacked into $root"

$inner = @(Get-Content -LiteralPath (Join-Path $root 'SHA256SUMS.txt') | Where-Object { $_.Trim() })
$listed = @{}
foreach ($l in $inner) {
    $parts = $l -split '\s+', 2
    $listed[$parts[1]] = $parts[0].ToLowerInvariant()
}
$present = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($root.Length + 1).Replace('\', '/') } | Where-Object { $_ -ne 'SHA256SUMS.txt' })
$bad = @($present | Where-Object { -not $listed.ContainsKey($_) -or (Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $listed[$_] })
$absent = @($listed.Keys | Where-Object { $present -notcontains $_ })
Check ($bad.Count -eq 0 -and $absent.Count -eq 0) "every unpacked file matches the archive's SHA256SUMS.txt and nothing else is present (bad: [$($bad -join ', ')], absent: [$($absent -join ', ')])"
$forbidden = @($present | Where-Object { $_ -match '(^|/)config\.yaml$|\.log$|\.bak|(^|/)builds/|sbgen-tool|diag-tool|snapshot-tool|ownercheck' })
Check ($forbidden.Count -eq 0) "no local config, log, backup or dev tool in the archive [$($forbidden -join ', ')]"

$release = Get-Content -Raw -LiteralPath (Join-Path $root 'RELEASE.json') | ConvertFrom-Json
$exe = Join-Path $root 'bin\watchdog.exe'
$cfg = Join-Path $root 'config.yaml'

# ---- 2. identity --------------------------------------------------------------
$ver = (& $exe version 2>$null) -join "`n"
Check ($LASTEXITCODE -eq 0 -and $ver -match [regex]::Escape("v$($release.version)") -and $ver -match [regex]::Escape($release.go)) "watchdog version reports v$($release.version) and $($release.go): $($ver -replace "`n", ' | ')"
$stamp = if ($ver -match 'commit ([0-9a-f]{12})(\+dirty)?') { $Matches[1] + $Matches[2] } else { '' }
Check ($stamp -and $release.commit.StartsWith($stamp)) "binary names the release commit $($release.commit.Substring(0, 12)) with no +dirty (stamp: '$stamp')"

# ---- 3. config generation -------------------------------------------------------
Push-Location $root
try {
    & $exe init --config $cfg 2>$null | ForEach-Object { Write-Host "  $_" }
    Check ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $cfg)) 'watchdog init generated config.yaml'

    # ---- 4. doctor (pre-flight) -----------------------------------------------
    $doc = @(& $exe check --config $cfg 2>$null)
    $doc | ForEach-Object { Write-Host "  $_" }
    Check ($LASTEXITCODE -eq 0) 'watchdog check (doctor) reports no ERROR on the generated config'

    function Wait-Ready([System.Diagnostics.Process] $Proc) {
        $deadline = (Get-Date).AddSeconds($ReadyTimeoutSec)
        while ((Get-Date) -lt $deadline) {
            if ($Proc.HasExited) { return "watchdog exited early with code $($Proc.ExitCode)" }
            try {
                $irm = @{ Uri = 'http://127.0.0.1:9090/version'; TimeoutSec = 3; ErrorAction = 'Stop' }
                if ($PSVersionTable.PSVersion.Major -ge 6) { $irm.NoProxy = $true }
                $v = Invoke-RestMethod @irm
                $tun = Get-NetAdapter -Name 'singbox-master-tun' -ErrorAction SilentlyContinue
                if ($v -and $tun -and $tun.Status -eq 'Up') { return '' }
            }
            catch {}
            Start-Sleep -Seconds 2
        }
        return "sing-box did not answer on 127.0.0.1:9090 with its TUN up within $ReadyTimeoutSec s"
    }

    function Invoke-Cycle([int] $N) {
        $p = Start-Process -FilePath $exe -ArgumentList @('--headless', '--config', "`"$cfg`"") -WorkingDirectory $root -PassThru
        Write-Host "[smoke] start #$N -> PID $($p.Id)"
        $why = Wait-Ready $p
        Check ($why -eq '') "start #$N as Administrator: sing-box up and its TUN adapter Up $why"
        if ($why -eq '') {
            $doc2 = @(& $exe check --config $cfg 2>$null)
            $errs = @($doc2 | Where-Object { $_ -match '^\[doctor/ERROR\]|^ERROR' })
            $errs | ForEach-Object { Write-Host "  $_" }
            Check ($errs.Count -eq 0) "start #$N`: doctor against the running stack reports no ERROR"
        }
        & $exe stop --pid $p.Id --timeout 30s 2>&1 | ForEach-Object { Write-Host "  $_" }
        $stopExit = $LASTEXITCODE
        $exited = $p.WaitForExit(30000)
        Check ($stopExit -eq 0 -and $exited -and $p.ExitCode -eq 0) "stop #$N`: graceful (stop exit $stopExit, watchdog exit $(if ($exited) { $p.ExitCode } else { 'still running' }))"
        Start-Sleep -Seconds 2
        $orphans = @(Get-Process -Name sing-box -ErrorAction SilentlyContinue)
        Check ($orphans.Count -eq 0) "stop #$N`: no sing-box left running"
        $tun = Get-NetAdapter -Name 'singbox-master-tun' -ErrorAction SilentlyContinue
        Check (-not $tun -or $tun.Status -ne 'Up') "stop #$N`: TUN adapter not left up ($(if ($tun) { $tun.Status } else { 'removed' }))"
        if (-not $exited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }

    # ---- 5-8. run, doctor, stop, run again -----------------------------------
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $StaticOnly -and -not $elevated) { throw 'the run / stop steps need an elevated shell (sing-box creates a TUN adapter); rerun as Administrator or use -StaticOnly' }
    if ($StaticOnly) {
        Write-Host '[smoke] -StaticOnly: start / stop / restart steps skipped (they need a disposable machine)' -ForegroundColor Yellow
    }
    else {
        Invoke-Cycle 1
        Invoke-Cycle 2
    }
}
finally {
    Pop-Location
    if ($LogDir) {
        New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
        Get-ChildItem -LiteralPath $root -Recurse -File -Include '*.log', 'sing-box.effective.json', 'config.yaml' -ErrorAction SilentlyContinue |
            ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $LogDir $_.Name) -Force }
    }
    if (-not $Keep) { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($script:failures -gt 0) {
    Write-Host "[smoke] $($script:failures) check(s) failed" -ForegroundColor Red
    exit 1
}
Write-Host "[smoke] all checks passed for vpn-pilot $($release.version)" -ForegroundColor Green
