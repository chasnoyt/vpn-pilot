param(
    [string]$ConfigPath = ".\config.yaml"
)

$ErrorActionPreference = "Stop"

$resolved = Resolve-Path -LiteralPath $ConfigPath -ErrorAction SilentlyContinue
if (-not $resolved) {
    throw "Config file not found: $ConfigPath"
}

$path = $resolved.Path
$timestamp = Get-Date -Format "yyyy-MM-dd-HH-mm-ss"
$backup = "$path.bak.first-start.$timestamp"
Copy-Item -LiteralPath $path -Destination $backup -Force

$backupDir = Split-Path -Parent $path
$backupLeaf = (Split-Path -Leaf $path) + ".bak*"
$oldBackups = Get-ChildItem -LiteralPath $backupDir -Filter $backupLeaf -File |
    Sort-Object LastWriteTimeUtc, Name -Descending |
    Select-Object -Skip 1
foreach ($old in $oldBackups) {
    Remove-Item -LiteralPath $old.FullName -Force
}

$lines = Get-Content -LiteralPath $path
$out = New-Object System.Collections.Generic.List[string]
$skipBlock = $false

foreach ($line in $lines) {
    if ($skipBlock) {
        if ($line -match '^[A-Za-z0-9_".-]+\s*:') {
            $skipBlock = $false
        }
        else {
            continue
        }
    }

    if ($line -match '^(clients|profiles)\s*:') {
        $skipBlock = $true
        continue
    }
    if ($line -match '^default_profile\s*:') {
        continue
    }

    $out.Add($line)
}

Set-Content -LiteralPath $path -Value $out -Encoding UTF8
Write-Host "Reset first-start sections in $path"
Write-Host "Backup: $backup"
if ($oldBackups.Count -gt 0) {
    Write-Host "Removed old backups: $($oldBackups.Count)"
}
