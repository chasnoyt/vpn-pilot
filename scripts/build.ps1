param(
    [switch] $Release
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'lib\site.ps1')
$localGoCache = Join-Path $repoRoot ".gocache"
$buildStateDir = Join-Path $repoRoot ".build"
$buildStatePath = Join-Path $buildStateDir "state.json"

function Test-WritableDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path
    )

    try {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
        $probe = Join-Path $Path (".codex-write-test-{0}.tmp" -f ([guid]::NewGuid()))
        Set-Content -Path $probe -Value "ok" -NoNewline
        Remove-Item -Path $probe -Force
        return $true
    } catch {
        return $false
    }
}

function Set-ObjectProperty {
    param(
        [Parameter(Mandatory = $true)]
        [psobject] $Object,
        [Parameter(Mandatory = $true)]
        [string] $Name,
        [Parameter(Mandatory = $true)]
        $Value
    )

    # Add-Member -Force works under both FullLanguage and ConstrainedLanguage.
    # The plain `$Object.$Name = $Value` form fails in CLM with
    # "Cannot set property. Property setting is supported only on core types
    # in this language mode" because dynamic note-property assignment on
    # PSCustomObject is restricted; Add-Member is a cmdlet (always allowed)
    # and -Force replaces an existing note-property.
    Add-Member -InputObject $Object -NotePropertyName $Name -NotePropertyValue $Value -Force
}

function Ensure-ObjectProperty {
    param(
        [Parameter(Mandatory = $true)]
        [psobject] $Object,
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop -and $prop.Value -is [pscustomobject]) {
        return $prop.Value
    }

    $value = [pscustomobject]@{}
    Set-ObjectProperty -Object $Object -Name $Name -Value $value
    return $value
}

function Read-BuildState {
    if (Test-Path $buildStatePath) {
        try {
            $raw = Get-Content -Raw -Path $buildStatePath
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                return ($raw | ConvertFrom-Json)
            }
        } catch {
            # A corrupt local state file should not block a build; start fresh.
        }
    }
    return [pscustomobject]@{}
}

function Get-CurrentBuildNumber {
    param(
        [Parameter(Mandatory = $true)]
        [psobject] $State
    )

    $counters = Ensure-ObjectProperty -Object $State -Name "counters"
    $prop = $counters.PSObject.Properties["watchdog_build"]
    if ($null -eq $prop) {
        return 0
    }
    try {
        return [int] $prop.Value
    } catch {
        return 0
    }
}

function Update-BuildState {
    param(
        [Parameter(Mandatory = $true)]
        [psobject] $State,
        [Parameter(Mandatory = $true)]
        [int] $BuildNumber,
        [Parameter(Mandatory = $true)]
        [string] $BuildTime
    )

    Set-ObjectProperty -Object $State -Name "schema" -Value 1
    $counters = Ensure-ObjectProperty -Object $State -Name "counters"
    Set-ObjectProperty -Object $counters -Name "watchdog_build" -Value $BuildNumber

    $lastBuild = Ensure-ObjectProperty -Object $State -Name "last_build"
    $watchdog = Ensure-ObjectProperty -Object $lastBuild -Name "watchdog"
    Set-ObjectProperty -Object $watchdog -Name "number" -Value $BuildNumber
    Set-ObjectProperty -Object $watchdog -Name "time" -Value $BuildTime

    New-Item -ItemType Directory -Force -Path $buildStateDir | Out-Null
    $State | ConvertTo-Json -Depth 10 | Set-Content -Path $buildStatePath -Encoding UTF8
}

if ([string]::IsNullOrWhiteSpace($env:GOCACHE) -or -not (Test-WritableDirectory -Path $env:GOCACHE)) {
    $env:GOCACHE = $localGoCache
    New-Item -ItemType Directory -Force -Path $env:GOCACHE | Out-Null
}

Push-Location $repoRoot
try {
    # B151: no personal token may enter a tracked source file. The denylist is personal and
    # outside git (scripts\personal-data-check.ps1), so a checkout without one skips this.
    & (Join-Path $PSScriptRoot 'personal-data-check.ps1')
    if ($LASTEXITCODE -eq 1) { throw '[build] personal data in tracked files - scripts\personal-data-check.ps1 lists file + denylist line; move the value to the site pack (scripts\lib\site.ps1)' }
    New-Item -ItemType Directory -Force -Path ".\bin" | Out-Null

    $state = Read-BuildState
    $buildNumber = (Get-CurrentBuildNumber -State $state) + 1
    $buildTime = Get-Date -Format "yyyy-MM-ddTHH:mm:sszzz"
    # Version comes from the repository's VERSION file -- the one source the
    # release packager (scripts\release.ps1), the tag check in CI and this dev
    # build all read. Bump it there (SemVer) when cutting a release.
    $versionFile = Join-Path $repoRoot "VERSION"
    if (-not (Test-Path -LiteralPath $versionFile)) { throw "VERSION file not found at $versionFile" }
    $buildVersion = (Get-Content -Raw -LiteralPath $versionFile).Trim()
    if ($buildVersion -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "VERSION '$buildVersion' is not SemVer (MAJOR.MINOR.PATCH[-pre])" }
    # A checkout without a site pack builds the English interface, like a release.
    $uiLanguage = Get-PilotSiteValue $repoRoot 'ui_language' 'en'
    if ($uiLanguage -notin 'en', 'ru') { throw "site pack ui_language '$uiLanguage' must be en or ru" }
    $ldflags = "-X singbox-watchdog/internal/i18n.defaultLanguage=$uiLanguage " +
               "-X singbox-watchdog/internal/buildinfo.Version=$buildVersion " +
               "-X singbox-watchdog/internal/buildinfo.BuildNumber=$buildNumber " +
               "-X singbox-watchdog/internal/buildinfo.BuildTime=$buildTime " +
               "-X singbox-watchdog/internal/buildinfo.Number=$buildNumber " +
               "-X singbox-watchdog/internal/buildinfo.Time=$buildTime"
    $goArgs = @("build")
    if ($Release) {
        $goArgs += "-trimpath"
        $ldflags = "-s -w $ldflags"
    }
    $goArgs += @("-ldflags", $ldflags, "-o", ".\bin\watchdog.exe", ".\cmd\watchdog")

    # Back up the current watchdog.exe before the build overwrites it, so a bad
    # build is always one copy away from rollback (never silently destroy a
    # working binary). Backups land in .build\backups\ (gitignored via .build/ +
    # *.exe) and are NOT pruned -- the user owns that folder.
    if (Test-Path ".\bin\watchdog.exe") {
        $backupDir = ".\.build\backups"
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        $prevNum = $buildNumber - 1
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $backupPath = Join-Path $backupDir ("watchdog.b{0}.{1}.exe" -f $prevNum, $stamp)
        Copy-Item ".\bin\watchdog.exe" $backupPath -Force
        Write-Host "[build] backed up previous build (b$prevNum) -> $backupPath" -ForegroundColor DarkGray
    }

    & go @goArgs
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        exit $code
    }

    # Single source of truth: rebuild the auxiliary CLI tools in the same pass so
    # they never go stale relative to watchdog.exe. A stale sbgen-tool/diag-tool
    # emits the OLD sing-box config format and misleads diagnostics (2026-06-14:
    # bin\sbgen-tool.exe was 17 days behind and produced a phantom
    # dns.servers[].type schema error). Same ldflags => identical buildinfo.
    foreach ($tool in 'sbgen-tool', 'diag-tool', 'snapshot-tool', 'ownercheck', 'cisco-login') {
        $toolArgs = @("build")
        if ($Release) { $toolArgs += "-trimpath" }
        $toolArgs += @("-ldflags", $ldflags, "-o", ".\bin\$tool.exe", ".\cmd\$tool")
        & go @toolArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[build] $tool build failed (exit $LASTEXITCODE)"
            exit $LASTEXITCODE
        }
        Write-Host "[build] built bin\$tool.exe (in sync with watchdog)" -ForegroundColor DarkGray
    }

    Update-BuildState -State $state -BuildNumber $buildNumber -BuildTime $buildTime

    # Sign watchdog.exe so SimpleWall (and other AV / firewall trust stores)
    # don't flag every rebuild. Fail-soft: if the dev cert is missing,
    # sign-binary.ps1 prints a hint and exits 0. Run `sign-setup.ps1` once
    # to bootstrap.
    $signScript = Join-Path $PSScriptRoot 'sign-binary.ps1'
    if ($env:VPN_PILOT_SKIP_SIGNING -ne '1' -and (Test-Path $signScript)) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $signScript `
            ".\bin\watchdog.exe" ".\bin\sbgen-tool.exe" ".\bin\diag-tool.exe" ".\bin\snapshot-tool.exe" ".\bin\ownercheck.exe" ".\bin\cisco-login.exe"
    }

    # Build rule: keep a numbered copy of each (signed) build in bin\builds\ as
    # watchdog.b<N>.exe, so any prior build is retrievable by its build number.
    # Copied AFTER signing so the archived exe carries the signature. Distinct
    # from .build\backups\ (which snapshots the PREVIOUS exe before overwrite);
    # this archives the build just produced. Not pruned -- the user owns the
    # folder. Gitignored via *.exe.
    $buildsDir = ".\bin\builds"
    New-Item -ItemType Directory -Force -Path $buildsDir | Out-Null
    $numberedCopy = Join-Path $buildsDir ("watchdog.b{0}.exe" -f $buildNumber)
    Copy-Item ".\bin\watchdog.exe" $numberedCopy -Force
    Write-Host "[build] archived build b$buildNumber -> $numberedCopy" -ForegroundColor DarkGray

    # SimpleWall identifies apps by (path + SHA256 of file contents). Every
    # rebuild changes the hash -> SimpleWall raises an "unknown app" prompt for
    # the same watchdog.exe path. Bootstrap script lives at
    # the optional SimpleWall hook from the site pack and rewrites the hash
    # in SimpleWall's profile.xml so the existing rule keeps
    # matching. Fail-soft on absence -- most dev machines won't have SimpleWall
    # installed and the script is opt-in.
    $simpleWallHook = Get-PilotSiteValue $repoRoot 'build_simplewall_hook'
    if ($simpleWallHook -and (Test-Path -LiteralPath $simpleWallHook -PathType Leaf)) {
        Write-Host "[build] running SimpleWall hash sync: $simpleWallHook" -ForegroundColor DarkGray
        # The fail-soft below only works if the hook's stderr cannot abort us.
        # With $ErrorActionPreference='Stop' (set at the top of this file), a
        # native command writing to stderr under 2>&1 raises a terminating
        # NativeCommandError, so build.ps1 died here -- AFTER a successful
        # compile, before `exit 0`. `task build` then reported failure, and
        # restart.ps1 honoured its contract by refusing to start: the machine
        # was left with a freshly built binary and no running VPN (2026-09-15,
        # twice, while SimpleWall was not even installed on this host).
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $simpleWallHook 2>&1 |
                ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
        } catch {
            Write-Warning "[build] SimpleWall hash sync threw: $($_.Exception.Message)"
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "[build] SimpleWall hook exit=$LASTEXITCODE. Build itself succeeded."
        }
    }

    exit 0
} finally {
    Pop-Location
}
