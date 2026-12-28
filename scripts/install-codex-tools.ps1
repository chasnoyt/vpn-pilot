#requires -Version 5.1
<#
.SYNOPSIS
Installs the host-side toolchain needed by this repo and by Codex sandbox runs.

.DESCRIPTION
Run this from a normal Windows terminal on the host, not from inside Codex.
The script installs real executables in Codex-readable directories instead of
depending on WinGet reparse-point links, which the Codex sandbox may not run.

Installed/checked:
- Git, Go, PowerShell 7
- go-task task.exe into %USERPROFILE%\go\bin
- golangci-lint.exe into %USERPROFILE%\go\bin
- GitHub CLI, ripgrep, jq
- nssm.exe into %USERPROFILE%\.local\bin
- bundled sing-box.exe through scripts/fetch-singbox.ps1

After completion, restart Codex Desktop so the sandbox picks up PATH/config.
#>
param(
    [ValidateSet("Auto", "Winget", "Chocolatey", "None")]
    [string] $PackageManager = "Auto",

    [string] $TaskVersion = "latest",
    [string] $GolangCILintVersion = "v2.11.4",

    [switch] $RequiredOnly,
    [switch] $SkipSingBox,
    [switch] $SkipCodexConfig,
    [switch] $NoPathUpdate
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$userGoBin = Join-Path $env:USERPROFILE "go\bin"
$userLocalBin = Join-Path $env:USERPROFILE ".local\bin"
$codexConfig = Join-Path $repoRoot ".codex\config.toml"
$codexConfigTemplate = Join-Path $repoRoot ".codex\config.example.toml"

function Write-Step {
    param([string] $Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string] $Message)
    Write-Host "OK  $Message" -ForegroundColor Green
}

function Write-WarnLine {
    param([string] $Message)
    Write-Host "WARN $Message" -ForegroundColor Yellow
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-PathForCurrentProcess {
    param([string] $Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    $parts = @($env:PATH -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($parts -notcontains $Path) {
        $env:PATH = "$Path;$env:PATH"
    }
}

function Add-UserPath {
    param([string] $Path)
    if ($NoPathUpdate -or [string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @($current -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($parts -contains $Path) {
        Write-Ok "User PATH already contains $Path"
        return
    }
    $newPath = if ([string]::IsNullOrWhiteSpace($current)) { $Path } else { "$current;$Path" }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Ok "Added to User PATH: $Path"
}

function Add-CommonToolPaths {
    Add-PathForCurrentProcess $userGoBin
    Add-PathForCurrentProcess $userLocalBin
    Add-PathForCurrentProcess "C:\Program Files\Go\bin"
    Add-PathForCurrentProcess "C:\Program Files\Git\cmd"
    Add-PathForCurrentProcess "C:\Program Files\PowerShell\7"
    Add-PathForCurrentProcess "C:\Program Files\GitHub CLI"
    Add-PathForCurrentProcess "C:\ProgramData\chocolatey\bin"
    Add-PathForCurrentProcess (Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links")
}

function Get-SelectedPackageManager {
    if ($PackageManager -ne "Auto") {
        return $PackageManager
    }
    if (Get-Command winget.exe -ErrorAction SilentlyContinue) {
        return "Winget"
    }
    if (Get-Command choco.exe -ErrorAction SilentlyContinue) {
        return "Chocolatey"
    }
    return "None"
}

function Ensure-PackageTool {
    param(
        [string] $Name,
        [string] $Command,
        [string] $WingetId,
        [string] $ChocoPackage
    )

    if (Get-Command $Command -ErrorAction SilentlyContinue) {
        Write-Ok "$Name is already available"
        return
    }

    $pm = Get-SelectedPackageManager
    switch ($pm) {
        "Winget" {
            if ([string]::IsNullOrWhiteSpace($WingetId)) {
                throw "$Name is missing and no WinGet id is configured."
            }
            Write-Step "Installing $Name via WinGet"
            & winget.exe install --id $WingetId -e --accept-package-agreements --accept-source-agreements
            if ($LASTEXITCODE -ne 0) {
                throw "winget failed installing $Name with exit code $LASTEXITCODE"
            }
        }
        "Chocolatey" {
            if ([string]::IsNullOrWhiteSpace($ChocoPackage)) {
                throw "$Name is missing and no Chocolatey package is configured."
            }
            if (-not (Test-Admin)) {
                throw "$Name is missing. Chocolatey installation requires an elevated PowerShell session."
            }
            Write-Step "Installing $Name via Chocolatey"
            & choco.exe install $ChocoPackage -y --no-progress
            if ($LASTEXITCODE -ne 0) {
                throw "choco failed installing $Name with exit code $LASTEXITCODE"
            }
        }
        default {
            throw "$Name is missing and neither winget.exe nor choco.exe is available."
        }
    }
}

function Ensure-GoTool {
    param(
        [string] $Name,
        [string] $Package,
        [string] $Version,
        [string] $ExeName
    )

    $target = Join-Path $userGoBin $ExeName
    if (Test-Path -LiteralPath $target) {
        Write-Ok "$Name already installed at $target"
        return
    }

    Ensure-PackageTool -Name "Go" -Command "go.exe" -WingetId "GoLang.Go" -ChocoPackage "golang"
    Add-CommonToolPaths
    if (-not (Get-Command go.exe -ErrorAction SilentlyContinue)) {
        throw "Go was installed but go.exe is not visible in the current PATH. Reopen the terminal and rerun this script."
    }
    New-Item -ItemType Directory -Path $userGoBin -Force | Out-Null
    Add-PathForCurrentProcess $userGoBin

    Write-Step "Installing $Name with go install"
    $oldGoBin = $env:GOBIN
    try {
        $env:GOBIN = $userGoBin
        & go.exe install "$Package@$Version"
        if ($LASTEXITCODE -ne 0) {
            throw "go install failed for $Name with exit code $LASTEXITCODE"
        }
    }
    finally {
        $env:GOBIN = $oldGoBin
    }

    if (-not (Test-Path -LiteralPath $target)) {
        throw "$Name install finished but $target was not created."
    }
    Write-Ok "Installed $Name at $target"
}

function Install-Nssm {
    if (Get-Command nssm.exe -ErrorAction SilentlyContinue) {
        Write-Ok "nssm is already available"
        return
    }

    New-Item -ItemType Directory -Path $userLocalBin -Force | Out-Null
    $target = Join-Path $userLocalBin "nssm.exe"
    if (Test-Path -LiteralPath $target) {
        Write-Ok "nssm already installed at $target"
        Add-PathForCurrentProcess $userLocalBin
        return
    }

    Write-Step "Installing nssm into $userLocalBin"
    $url = "https://nssm.cc/release/nssm-2.24.zip"
    # Pinned SHA256 for nssm-2.24.zip -- OOB source. Empty → warn-only.
    # Set $env:VPNPILOT_REQUIRE_SHA=1 to make missing pin a hard error.
    # Cross-checked 2026-06-11: Scoop Main manifest (nssm.json @ 74e1f9e3,
    # 2017-01-01) and a fresh nssm.cc download hashed locally -- both agree.
    $nssmExpectedSHA256 = '727D1E42275C605E0F04ABA98095C38A8E1E46DEF453CDFFCE42869428AA6743'
    $staging = Join-Path ([IO.Path]::GetTempPath()) "nssm-install-$([Guid]::NewGuid())"
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    try {
        $zip = Join-Path $staging "nssm-2.24.zip"
        $curl = Get-Command curl.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($curl) {
            & $curl.Source -L --fail --retry 3 --connect-timeout 30 --max-time 300 -o $zip $url
            if ($LASTEXITCODE -ne 0) {
                throw "curl.exe failed with exit code $LASTEXITCODE"
            }
        }
        else {
            Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        }

        if ([string]::IsNullOrWhiteSpace($nssmExpectedSHA256)) {
            $msg = "No pinned SHA256 for nssm-2.24.zip -- integrity NOT verified. Get hash from trusted OOB source and fill \$nssmExpectedSHA256."
            if ($env:VPNPILOT_REQUIRE_SHA -eq '1') { throw $msg }
            Write-WarnLine $msg
        }
        else {
            $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToUpperInvariant()
            $expectedUpper = $nssmExpectedSHA256.ToUpperInvariant()
            if ($actual -ne $expectedUpper) {
                Remove-Item -Path $zip -Force -ErrorAction SilentlyContinue
                throw "SHA256 mismatch for nssm-2.24.zip: expected $expectedUpper, got $actual (archive removed)."
            }
            Write-Ok "SHA256 verified for nssm-2.24.zip"
        }

        Expand-Archive -Path $zip -DestinationPath $staging -Force
        $source = Join-Path $staging "nssm-2.24\win64\nssm.exe"
        if (-not (Test-Path -LiteralPath $source)) {
            throw "nssm.exe not found in extracted archive at $source"
        }
        Copy-Item -Path $source -Destination $target -Force
        Add-PathForCurrentProcess $userLocalBin
        Write-Ok "Installed nssm at $target"
    }
    finally {
        Remove-Item -Path $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Ensure-CodexConfigFile {
    if ($SkipCodexConfig) {
        return $false
    }
    if (Test-Path -LiteralPath $codexConfig) {
        return $true
    }

    $codexDir = Split-Path -Parent $codexConfig
    if (-not (Test-Path -LiteralPath $codexDir)) {
        New-Item -ItemType Directory -Path $codexDir -Force | Out-Null
    }

    if (Test-Path -LiteralPath $codexConfigTemplate) {
        # The template says %USERPROFILE% instead of anyone's profile path; TOML wants the
        # backslashes doubled.
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $template = [IO.File]::ReadAllText($codexConfigTemplate, $utf8NoBom)
        $template = $template.Replace('%USERPROFILE%', $env:USERPROFILE.Replace('\', '\\'))
        [IO.File]::WriteAllText($codexConfig, $template, $utf8NoBom)
        Write-Ok "Created Codex config from template: $codexConfig"
        return $true
    }

    Write-WarnLine "Codex config not found: $codexConfig"
    return $false
}

function Ensure-CodexReadPermission {
    param([string] $Path)
    if ($SkipCodexConfig -or [string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    if (-not (Ensure-CodexConfigFile)) {
        return
    }

    $full = [IO.Path]::GetFullPath($Path)
    $escaped = $full.Replace("\", "\\")
    $line = '"' + $escaped + '" = "read"'
    $content = @(Get-Content -LiteralPath $codexConfig)
    if ($content -contains $line) {
        Write-Ok "Codex config already allows $full"
        return
    }

    $sectionIndex = -1
    for ($i = 0; $i -lt $content.Count; $i++) {
        if ($content[$i].Trim() -eq "[permissions.settings_local.filesystem]") {
            $sectionIndex = $i
            break
        }
    }
    if ($sectionIndex -lt 0) {
        throw "Could not find [permissions.settings_local.filesystem] in $codexConfig"
    }

    $insertIndex = $sectionIndex + 1
    while ($insertIndex -lt $content.Count -and $content[$insertIndex].Trim() -ne "" -and -not $content[$insertIndex].TrimStart().StartsWith("[")) {
        $insertIndex++
    }
    $updated = @()
    if ($insertIndex -gt 0) {
        $updated += $content[0..($insertIndex - 1)]
    }
    $updated += $line
    if ($insertIndex -lt $content.Count) {
        $updated += $content[$insertIndex..($content.Count - 1)]
    }
    Set-Content -LiteralPath $codexConfig -Value $updated
    Write-Ok "Added Codex read permission for $full"
}

function Show-Tool {
    param([string] $Command)
    $cmd = Get-Command $Command -ErrorAction SilentlyContinue
    if ($cmd) {
        Write-Host ("{0,-18} {1}" -f $Command, $cmd.Source)
    }
    else {
        Write-Host ("{0,-18} MISSING" -f $Command) -ForegroundColor Yellow
    }
}

Write-Step "Preparing PATH directories"
New-Item -ItemType Directory -Path $userGoBin, $userLocalBin -Force | Out-Null
Add-CommonToolPaths

Write-Step "Installing required host tools"
Ensure-PackageTool -Name "Git" -Command "git.exe" -WingetId "Git.Git" -ChocoPackage "git"
Ensure-PackageTool -Name "Go" -Command "go.exe" -WingetId "GoLang.Go" -ChocoPackage "golang"
Ensure-PackageTool -Name "PowerShell 7" -Command "pwsh.exe" -WingetId "Microsoft.PowerShell" -ChocoPackage "powershell-core"

Write-Step "Installing Go-based tools into a real Codex-readable bin directory"
Ensure-GoTool -Name "Task" -Package "github.com/go-task/task/v3/cmd/task" -Version $TaskVersion -ExeName "task.exe"

if (-not $RequiredOnly) {
    Ensure-GoTool -Name "golangci-lint" -Package "github.com/golangci/golangci-lint/v2/cmd/golangci-lint" -Version $GolangCILintVersion -ExeName "golangci-lint.exe"

    Write-Step "Installing recommended host tools"
    Ensure-PackageTool -Name "GitHub CLI" -Command "gh.exe" -WingetId "GitHub.cli" -ChocoPackage "gh"
    Ensure-PackageTool -Name "ripgrep" -Command "rg.exe" -WingetId "BurntSushi.ripgrep.MSVC" -ChocoPackage "ripgrep"
    Ensure-PackageTool -Name "jq" -Command "jq.exe" -WingetId "jqlang.jq" -ChocoPackage "jq"
    Install-Nssm
}

Write-Step "Updating User PATH"
Add-UserPath $userGoBin
Add-UserPath $userLocalBin

Write-Step "Updating Codex filesystem permissions"
Ensure-CodexReadPermission $userGoBin
Ensure-CodexReadPermission $userLocalBin
Ensure-CodexReadPermission "C:\ProgramData\chocolatey\bin"
Ensure-CodexReadPermission "C:\Program Files\Git\cmd"
Ensure-CodexReadPermission "C:\Program Files\GitHub CLI"
Ensure-CodexReadPermission "C:\Program Files\PowerShell\7"

if (-not $SkipSingBox) {
    Write-Step "Fetching bundled sing-box"
    & (Join-Path $PSScriptRoot "fetch-singbox.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "fetch-singbox.ps1 failed with exit code $LASTEXITCODE"
    }
}

Write-Step "Current tool resolution"
Show-Tool "git.exe"
Show-Tool "go.exe"
Show-Tool "pwsh.exe"
Show-Tool "task.exe"
Show-Tool "golangci-lint.exe"
Show-Tool "gh.exe"
Show-Tool "rg.exe"
Show-Tool "jq.exe"
Show-Tool "nssm.exe"

Write-Host ""
Write-Host "Done. Restart Codex Desktop before checking tools inside the Codex sandbox." -ForegroundColor Green
