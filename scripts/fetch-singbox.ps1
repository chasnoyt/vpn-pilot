<#
.SYNOPSIS
Downloads the pinned sing-box release, verifies it, and installs sing-box.exe
atomically into ./sing-box/.

.DESCRIPTION
The watchdog looks for a bundled sing-box binary at ./sing-box/sing-box.exe
(relative to watchdog.exe or cwd) when config.yaml does not specify an
explicit singbox.path. This script populates that location from the official
SagerNet/sing-box GitHub release.

What gets installed is decided by internal/singboxpin/pin.json -- the same
file the watchdog's first-run bootstrap embeds and the release packager reads
(B125). The pin carries the archive SHA-256 and size and the SHA-256 of the
sing-box.exe inside it; both are checked before anything in the destination
changes. The binary is staged next to the destination and renamed over it, so
an interrupted run leaves the previous binary (or none), never a truncated one.
VERSION is written last; LICENSE from the archive is installed alongside.

Idempotent: if the VERSION sidecar already matches the pinned version, the
existing binary is left in place. -Force reinstalls.

.PARAMETER Destination
Directory to install into. Defaults to ./sing-box/ in the current working
directory.

.PARAMETER PinPath
Pin manifest. Defaults to internal/singboxpin/pin.json in this repository.

.PARAMETER Platform
Pin asset key. Defaults to windows-amd64 (the only shipped platform).

.PARAMETER Force
Reinstall even if the sidecar VERSION matches.

.PARAMETER NoSign
Skip re-signing sing-box.exe with the local dev certificate. The release
packager uses it: a shipped binary must stay byte-identical to upstream (and
to exe_sha256 in the pin).

.EXAMPLE
.\scripts\fetch-singbox.ps1
Installs the pinned sing-box into .\sing-box\.

.EXAMPLE
.\scripts\fetch-singbox.ps1 -Destination .\bin\sing-box -Force
Reinstalls into .\bin\sing-box\ even if VERSION already matches.
#>
param(
    [string] $Destination = (Join-Path (Get-Location) 'sing-box'),
    [string] $PinPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'internal\singboxpin\pin.json'),
    [string] $Platform = 'windows-amd64',
    [switch] $Force,
    [switch] $NoSign
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # IWR progress bar costs 10x on 5.1

if (-not (Test-Path -LiteralPath $PinPath)) {
    throw "sing-box pin not found at $PinPath. It is the only source of the expected hashes; refusing an unverified install."
}
$pin = Get-Content -Raw -LiteralPath $PinPath | ConvertFrom-Json
$Version = [string] $pin.version
$asset = $pin.assets.$Platform
if ($null -eq $asset) {
    throw "No pinned sing-box build for '$Platform' in $PinPath; refusing an unverified install."
}
foreach ($field in 'archive', 'archive_sha256', 'archive_size', 'exe_sha256') {
    if ([string]::IsNullOrWhiteSpace([string] $asset.$field)) {
        throw "Pin entry '$Platform' has no $field; refusing an unverified install."
    }
}

# Windows PowerShell 5.1 can default to old TLS settings on some systems,
# which makes GitHub close the connection during Invoke-WebRequest.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
}
catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$archiveName = [string] $asset.archive
$url = '{0}/v{1}/{2}' -f ([string] $pin.release_base).TrimEnd('/'), $Version, $archiveName

$destExe = Join-Path $Destination 'sing-box.exe'
$versionFile = Join-Path $Destination 'VERSION'

if (-not $Force -and (Test-Path $destExe) -and (Test-Path $versionFile)) {
    $current = (Get-Content -Raw $versionFile).Trim()
    if ($current -eq $Version) {
        Write-Host "sing-box $Version already installed at $destExe"
        exit 0
    }
    Write-Host "Installed version is $current; upgrading to $Version."
}

if (-not (Test-Path $Destination)) {
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
}
$Destination = (Resolve-Path -LiteralPath $Destination).Path

# Staging lives INSIDE the destination directory so the final rename stays on
# one volume (atomic). A leading dot keeps it out of casual listings; it is
# removed in `finally` whatever happens.
$staging = Join-Path $Destination (".fetch-{0}" -f [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staging -Force | Out-Null

function Get-Sha256Upper([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

# Atomic replace of $Target by $Source (same volume). File.Replace swaps an
# existing file in one step; Move covers the first install.
function Set-FileAtomically([string] $Source, [string] $Target) {
    if (Test-Path -LiteralPath $Target) {
        [System.IO.File]::Replace($Source, $Target, [NullString]::Value)
    }
    else {
        [System.IO.File]::Move($Source, $Target)
    }
}

try {
    $zip = Join-Path $staging $archiveName
    Write-Host "Downloading $url"
    $iwr = @{ Uri = $url; OutFile = $zip; UseBasicParsing = $true }
    # pwsh 7 honours HTTPS_PROXY by itself; Windows PowerShell 5.1 only knows
    # the WinINET proxy, so hand it the env proxy explicitly when one is set.
    if ($PSVersionTable.PSVersion.Major -lt 6 -and $env:HTTPS_PROXY) {
        $iwr.Proxy = $env:HTTPS_PROXY
    }
    Invoke-WebRequest @iwr

    # Integrity BEFORE extraction: size, then hash, both from the pin (sourced
    # out of band -- never from a .sha256 file next to the archive, which a
    # compromised release would swap in lockstep).
    $size = (Get-Item -LiteralPath $zip).Length
    if ($size -ne [int64] $asset.archive_size) {
        throw "Size mismatch for $archiveName`: got $size bytes, pin says $($asset.archive_size). Nothing was installed."
    }
    $actual = Get-Sha256Upper $zip
    if ($actual -ne ([string] $asset.archive_sha256).ToUpperInvariant()) {
        throw "SHA256 mismatch for $archiveName`: expected $($asset.archive_sha256), got $actual. Either the download was tampered with or the pin is stale. Nothing was installed."
    }
    Write-Host "SHA256 verified for $archiveName ($actual)"

    $extractDir = Join-Path $staging 'x'
    Expand-Archive -LiteralPath $zip -DestinationPath $extractDir -Force
    $src = Get-ChildItem -LiteralPath $extractDir -Recurse -File -Filter 'sing-box.exe' | Select-Object -First 1
    if (-not $src) {
        throw "sing-box.exe not found in $archiveName"
    }
    $exeHash = Get-Sha256Upper $src.FullName
    if ($exeHash -ne ([string] $asset.exe_sha256).ToUpperInvariant()) {
        throw "SHA256 mismatch for sing-box.exe inside $archiveName`: expected $($asset.exe_sha256), got $exeHash. Nothing was installed."
    }

    # Stage the final bytes next to the destination, then swap them in. The
    # exe first; VERSION last, so a crash in between only costs a re-fetch.
    $stagedExe = Join-Path $staging 'sing-box.exe.new'
    Copy-Item -LiteralPath $src.FullName -Destination $stagedExe
    Set-FileAtomically $stagedExe $destExe

    $license = Get-ChildItem -LiteralPath $extractDir -Recurse -File -Filter 'LICENSE' | Select-Object -First 1
    if ($license) {
        if ($asset.license_sha256 -and (Get-Sha256Upper $license.FullName) -ne ([string] $asset.license_sha256).ToUpperInvariant()) {
            throw "SHA256 mismatch for LICENSE inside $archiveName."
        }
        $stagedLicense = Join-Path $staging 'LICENSE.new'
        Copy-Item -LiteralPath $license.FullName -Destination $stagedLicense
        Set-FileAtomically $stagedLicense (Join-Path $Destination 'LICENSE')
    }

    $stagedVersion = Join-Path $staging 'VERSION.new'
    [System.IO.File]::WriteAllText($stagedVersion, $Version, [System.Text.UTF8Encoding]::new($false))
    Set-FileAtomically $stagedVersion $versionFile

    Write-Host "Installed sing-box $Version -> $destExe (exe SHA256 $exeHash)"

    # Local-trust convenience only: re-sign with the dev cert so SimpleWall
    # does not prompt after every fetch. This CHANGES the file (it no longer
    # matches exe_sha256), which is why the release packager passes -NoSign.
    if (-not $NoSign) {
        $signScript = Join-Path $PSScriptRoot 'sign-binary.ps1'
        if (Test-Path $signScript) {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $signScript $destExe
        }
    }
}
finally {
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}
