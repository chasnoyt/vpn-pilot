<#
.SYNOPSIS
Builds the vpn-pilot release archive, its checksums and SBOMs (B128).

.DESCRIPTION
One path produces a release, locally and in CI:

  1. Source: a clean temporary local clone of -Ref (default HEAD), so local
     edits never leak into a release. A clone, not `git worktree add`: in a
     linked worktree `.git` is a file and the go command silently skips VCS
     stamping, which would ship a binary that cannot name its commit. CI passes -InPlace on its fresh
     checkout; a modified tracked file then aborts unless -AllowDirty.
  2. Version: the VERSION file (SemVer). With -Tag the tag must be v<VERSION>.
  3. Toolchain: the go.mod `toolchain` line (B127). `go env GOVERSION` must
     match it exactly, or the build stops -- a release built with another Go
     is not the release the pin describes.
  4. Build: bin\watchdog.exe with -trimpath, CGO off, -mod=readonly, VCS
     stamping on, and build number / time taken from the commit (rev-list
     count, commit time) instead of the clock, so the same commit and
     toolchain give the same bytes.
  5. sing-box: fetched through scripts\fetch-singbox.ps1 -NoSign, which
     checks the archive and the exe against internal\singboxpin\pin.json.
  6. Files: exactly scripts\release-files.txt plus the generated ones
     (watchdog.exe, sing-box.exe + VERSION + LICENSE, RELEASE.json,
     SHA256SUMS.txt). Any other file in the staging tree fails the build.
  7. Archive: a zip with sorted entries and every timestamp set to the
     commit time.
  8. Outside the zip: SHA256SUMS.txt over the release assets and CycloneDX
     SBOMs for watchdog.exe and sing-box.exe, each read from the build info
     embedded in the shipped binary.
  9. Content gate (B151): an external denylist of personal-data tokens is
     required up front (-DenylistPath or VPN_PILOT_RELEASE_DENYLIST) and the
     staged tree, binaries included, is scanned against it before the zip is
     written; a match fails the build and names only the file and the list
     line (scripts\release-content-check.ps1).

Build provenance (the signed statement tying the zip to this commit and
workflow) is created by the release workflow with GitHub artifact
attestations; see .github\workflows\release.yml.

.PARAMETER Ref
Git ref to build from a temporary local clone. Ignored with -InPlace.

.PARAMETER InPlace
Build from this checkout as it is (CI). Refuses modified tracked files
unless -AllowDirty.

.PARAMETER AllowDirty
Permit -InPlace on a modified tree. The result is marked "+dirty" by the Go
VCS stamp and must not be published.

.PARAMETER Tag
Release tag to validate against VERSION, e.g. v0.1.0.

.PARAMETER OutDir
Where the assets go. Default: dist\ in the repository.

.PARAMETER SkipSbom
Do not generate SBOMs (offline dry runs).

.PARAMETER DenylistPath
External UTF-8 file of personal-data tokens. Required, or supplied through
VPN_PILOT_RELEASE_DENYLIST. Checked before building and against staging content.

.EXAMPLE
.\scripts\release.ps1 -DenylistPath <path-to-denylist.txt>
Builds dist\vpn-pilot-<VERSION>-windows-amd64.zip from HEAD. Without a denylist
(parameter or VPN_PILOT_RELEASE_DENYLIST) the script stops before cloning.
#>
param(
    [string] $Ref = 'HEAD',
    [switch] $InPlace,
    [switch] $AllowDirty,
    [string] $Tag = '',
    [string] $OutDir = '',
    [switch] $SkipSbom,
    [string] $DenylistPath = $env:VPN_PILOT_RELEASE_DENYLIST
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $repoRoot 'dist' }
$cyclonedx = 'github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0'
$target = 'windows-amd64'

. (Join-Path $PSScriptRoot 'release-content-check.ps1')
# Fail before creating a clone or building anything if the input is absent.
$null = Read-ReleaseDenylist $DenylistPath
$DenylistPath = (Resolve-Path -LiteralPath $DenylistPath).Path

function Assert-Exit([string] $What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

function Get-Sha256Lower([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-RelativeFiles([string] $Dir) {
    $full = (Resolve-Path -LiteralPath $Dir).Path.TrimEnd('\')
    $list = @(Get-ChildItem -LiteralPath $full -Recurse -File -Force | ForEach-Object {
            $_.FullName.Substring($full.Length + 1).Replace('\', '/')
        })
    [Array]::Sort($list, [StringComparer]::Ordinal)
    return , $list
}

# Zip with sorted entries and fixed timestamps: same inputs, same bytes.
function New-DeterministicZip([string] $SourceDir, [string] $ZipPath, [string] $RootName, [DateTimeOffset] $Stamp) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    $fs = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::CreateNew)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($rel in (Get-RelativeFiles $SourceDir)) {
                $entry = $zip.CreateEntry("$RootName/$rel", [System.IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = $Stamp
                $in = [System.IO.File]::OpenRead((Join-Path $SourceDir $rel))
                $out = $entry.Open()
                try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
            }
        }
        finally { $zip.Dispose() }
    }
    finally { $fs.Dispose() }
}

$savedEnv = @{}
foreach ($k in 'CGO_ENABLED', 'GOOS', 'GOARCH', 'GOFLAGS') { $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k) }
$worktree = $null
$stageRoot = $null
try {
    # ---- 1. source ----------------------------------------------------------
    if ($InPlace) {
        $src = $repoRoot
        $dirty = @(git -C $src status --porcelain --untracked-files=no)
        Assert-Exit 'git status'
        if ($dirty.Count -gt 0 -and -not $AllowDirty) {
            throw "Tracked files are modified ($($dirty.Count)); a release is built from a commit. Commit them, build from a ref without -InPlace, or pass -AllowDirty for a throwaway build."
        }
    }
    else {
        $sha = (git -C $repoRoot rev-parse --verify "$Ref^{commit}").Trim()
        Assert-Exit "git rev-parse $Ref"
        # Under .build\ (gitignored): the same volume as the repository, so the
        # local clone can hardlink objects -- across volumes git fails with
        # "failed to create link ... Improper link".
        $worktree = Join-Path $repoRoot ('.build\release-src-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        git clone --quiet --local --no-checkout $repoRoot $worktree
        Assert-Exit 'git clone --local'
        git -C $worktree checkout --quiet --detach $sha
        Assert-Exit "git checkout $sha"
        $src = $worktree
    }

    # ---- 2. version ---------------------------------------------------------
    $version = (Get-Content -Raw -LiteralPath (Join-Path $src 'VERSION')).Trim()
    if ($version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "VERSION '$version' is not SemVer" }
    if ($Tag -and $Tag -ne "v$version") { throw "Tag '$Tag' does not match VERSION '$version' (expected v$version)" }
    $commit = (git -C $src rev-parse HEAD).Trim(); Assert-Exit 'git rev-parse'
    $commitTime = (git -C $src log -1 --format=%cI).Trim(); Assert-Exit 'git log'
    $buildNumber = (git -C $src rev-list --count HEAD).Trim(); Assert-Exit 'git rev-list'
    $stamp = [DateTimeOffset]::Parse($commitTime, [Globalization.CultureInfo]::InvariantCulture)

    # ---- 3. toolchain -------------------------------------------------------
    $tcLine = Select-String -LiteralPath (Join-Path $src 'go.mod') -Pattern '^toolchain\s+(go\S+)\s*$' | Select-Object -First 1
    if (-not $tcLine) { throw 'go.mod has no toolchain line; the release toolchain must be pinned (B127)' }
    $wantGo = $tcLine.Matches[0].Groups[1].Value
    Push-Location $src
    try { $haveGo = (go env GOVERSION).Trim() } finally { Pop-Location }
    Assert-Exit 'go env GOVERSION'
    if ($haveGo -ne $wantGo) {
        throw "Go toolchain is $haveGo, go.mod pins $wantGo. Unset GOTOOLCHAIN=local (or install $wantGo) and retry."
    }

    # ---- 4. build -----------------------------------------------------------
    $name = "vpn-pilot-$version-$target"
    $stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('vpn-pilot-stage-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $stage = Join-Path $stageRoot $name
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'bin\sing-box') | Out-Null

    $env:CGO_ENABLED = '0'; $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:GOFLAGS = '-mod=readonly'
    $bi = 'singbox-watchdog/internal/buildinfo'
    $ldflags = "-s -w -X $bi.Version=$version -X $bi.BuildNumber=$buildNumber -X $bi.BuildTime=$commitTime -X $bi.Number=$buildNumber -X $bi.Time=$commitTime -X singbox-watchdog/internal/i18n.defaultLanguage=en"
    Push-Location $src
    try {
        go build -trimpath -buildvcs=true -ldflags $ldflags -o (Join-Path $stage 'bin\watchdog.exe') ./cmd/watchdog
        Assert-Exit 'go build watchdog'
        # The binary must name the exact commit it was built from; a missing
        # stamp is a failure, not a pass (the smoke test relies on it).
        $vcs = @{}
        go version -m (Join-Path $stage 'bin\watchdog.exe') | ForEach-Object {
            if ($_ -match '^\s*build\s+(vcs\.\w+)=(.*)$') { $vcs[$Matches[1]] = $Matches[2].Trim() }
        }
        if ($vcs['vcs.revision'] -ne $commit) { throw "watchdog.exe carries vcs.revision='$($vcs['vcs.revision'])', expected $commit (no VCS stamp?)" }
        if ($vcs['vcs.modified'] -eq 'true' -and -not $AllowDirty) { throw 'watchdog.exe is stamped vcs.modified=true' }
    }
    finally { Pop-Location }
    Write-Host "[release] built bin/watchdog.exe ($haveGo, commit $($commit.Substring(0, 12)), build $buildNumber)"

    # ---- 5. sing-box --------------------------------------------------------
    $pinPath = Join-Path $src 'internal\singboxpin\pin.json'
    $pin = Get-Content -Raw -LiteralPath $pinPath | ConvertFrom-Json
    $host_ = (Get-Process -Id $PID).Path
    & $host_ -NoProfile -ExecutionPolicy Bypass -File (Join-Path $src 'scripts\fetch-singbox.ps1') `
        -Destination (Join-Path $stage 'bin\sing-box') -PinPath $pinPath -Platform $target -NoSign -Force
    Assert-Exit 'fetch-singbox.ps1'
    $sbExe = Join-Path $stage 'bin\sing-box\sing-box.exe'
    if ((Get-Sha256Lower $sbExe) -ne ([string] $pin.assets.$target.exe_sha256).ToLowerInvariant()) {
        throw 'sing-box.exe in the staging tree does not match the pin'
    }
    # GPLv3 section 6(d): object code conveyed with clear directions to its
    # Corresponding Source. The binary is the unmodified upstream build, so the
    # directions point at the upstream tag it was built from.
    $sbSource = @(
        "sing-box $($pin.version) -- unmodified upstream build by SagerNet, licensed GPL-3.0-or-later (see LICENSE in this folder).",
        '',
        'Corresponding Source:',
        "  https://github.com/SagerNet/sing-box/tree/v$($pin.version)",
        "  https://github.com/SagerNet/sing-box/archive/refs/tags/v$($pin.version).tar.gz",
        '',
        'Binary taken from:',
        "  $([string] $pin.release_base)/v$($pin.version)/$([string] $pin.assets.$target.archive)",
        "  archive SHA-256 $([string] $pin.assets.$target.archive_sha256)",
        "  sing-box.exe SHA-256 $([string] $pin.assets.$target.exe_sha256)"
    ) -join "`n"
    [System.IO.File]::WriteAllText((Join-Path $stage 'bin\sing-box\SOURCE.txt'), $sbSource + "`n", [System.Text.UTF8Encoding]::new($false))

    # ---- 6. allowlisted files ----------------------------------------------
    $allow = @(Get-Content -LiteralPath (Join-Path $src 'scripts\release-files.txt') |
            ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
    foreach ($rel in $allow) {
        $from = Join-Path $src $rel
        if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { throw "allowlisted file missing in the source tree: $rel" }
        $to = Join-Path $stage $rel
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $to) | Out-Null
        Copy-Item -LiteralPath $from -Destination $to
    }

    $generated = @('bin/watchdog.exe', 'bin/sing-box/sing-box.exe', 'bin/sing-box/VERSION', 'bin/sing-box/LICENSE', 'bin/sing-box/SOURCE.txt', 'RELEASE.json', 'SHA256SUMS.txt')
    $manifest = [ordered]@{
        name         = 'vpn-pilot'
        version      = $version
        tag          = "v$version"
        commit       = $commit
        commit_time  = $commitTime
        build_number = [int] $buildNumber
        go           = $haveGo
        target       = 'windows/amd64'
        sing_box     = [ordered]@{
            version        = [string] $pin.version
            archive        = [string] $pin.assets.$target.archive
            archive_sha256 = [string] $pin.assets.$target.archive_sha256
            exe_sha256     = [string] $pin.assets.$target.exe_sha256
        }
        files        = @($allow + $generated | Sort-Object)
    }
    [System.IO.File]::WriteAllText((Join-Path $stage 'RELEASE.json'), ($manifest | ConvertTo-Json -Depth 5) + "`n", [System.Text.UTF8Encoding]::new($false))

    # The staging tree must be exactly the allowlist plus what we generate.
    $want = @($allow + $generated | Where-Object { $_ -ne 'SHA256SUMS.txt' })
    [Array]::Sort($want, [StringComparer]::Ordinal)
    $have = Get-RelativeFiles $stage
    $extra = @($have | Where-Object { $want -notcontains $_ })
    $missing = @($want | Where-Object { $have -notcontains $_ })
    if ($extra.Count -or $missing.Count) {
        throw "staging tree does not match the allowlist. extra: [$($extra -join ', ')] missing: [$($missing -join ', ')]"
    }
    foreach ($f in $have) {
        if ($f -match '(^|/)config\.yaml$|\.log$|\.bak|(^|/)\.|\.json\.bak') { throw "forbidden file in staging tree: $f" }
    }

    # Per-file checksums inside the archive: what the smoke test verifies
    # after unpacking, and what a user can check with Get-FileHash.
    $sums = foreach ($f in $have) { '{0}  {1}' -f (Get-Sha256Lower (Join-Path $stage $f)), $f }
    [System.IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS.txt'), (($sums -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))

    # The file allowlist alone cannot detect personal text or embedded strings.
    Assert-ReleaseContent -Root $stage -DenylistPath $DenylistPath

    # ---- 7. archive ---------------------------------------------------------
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $OutDir = (Resolve-Path -LiteralPath $OutDir).Path
    $zipPath = Join-Path $OutDir "$name.zip"
    New-DeterministicZip -SourceDir $stage -ZipPath $zipPath -RootName $name -Stamp $stamp
    Write-Host "[release] wrote $zipPath"

    # ---- 8. SBOMs and checksums ----------------------------------------------
    $assets = @($zipPath)
    if (-not $SkipSbom) {
        # Both SBOMs are read from the shipped binaries' embedded build info
        # (`bin` mode): exactly the modules linked into the artifact, the Go
        # standard library version (-std; the toolchain is attack surface,
        # B127) and the VCS stamp -- no git access needed, so a worktree with
        # extensions the SBOM tool's git library does not know cannot break it.
        # No serial/timestamp keeps the SBOM reproducible for a commit.
        $sbomApp = Join-Path $OutDir "$name.watchdog.cdx.json"
        $sbomSb = Join-Path $OutDir "$name.sing-box.cdx.json"
        Push-Location $src
        try {
            go run $cyclonedx bin -json -licenses -std -noserial -notimestamp -version "v$version" -output $sbomApp (Join-Path $stage 'bin\watchdog.exe')
            Assert-Exit 'cyclonedx-gomod bin (watchdog)'
            go run $cyclonedx bin -json -std -noserial -notimestamp -version "v$($pin.version)" -output $sbomSb $sbExe
            Assert-Exit 'cyclonedx-gomod bin (sing-box)'
        }
        finally { Pop-Location }
        $assets += $sbomApp, $sbomSb
    }
    $outer = foreach ($a in $assets) { '{0}  {1}' -f (Get-Sha256Lower $a), (Split-Path -Leaf $a) }
    $sumsPath = Join-Path $OutDir 'SHA256SUMS.txt'
    [System.IO.File]::WriteAllText($sumsPath, (($outer -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))

    Write-Host ''
    Write-Host "[release] vpn-pilot $version ($commit) -- $haveGo, sing-box $($pin.version)"
    foreach ($line in $outer) { Write-Host "  $line" }
    Write-Host "[release] next: scripts\release-smoke.ps1 -Archive `"$zipPath`" -Sums `"$sumsPath`" (elevated, no other watchdog running)"
}
finally {
    foreach ($k in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $savedEnv[$k]) }
    if ($stageRoot -and (Test-Path -LiteralPath $stageRoot)) { Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue }
    if ($worktree -and (Test-Path -LiteralPath $worktree)) { Remove-Item -LiteralPath $worktree -Recurse -Force -ErrorAction SilentlyContinue }
}
