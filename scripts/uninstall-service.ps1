#requires -RunAsAdministrator
param([string] $ServiceName = 'singbox-watchdog')

$ErrorActionPreference = 'Stop'

$nssm = Get-Command nssm.exe -ErrorAction SilentlyContinue
if (-not $nssm) { throw "nssm.exe not on PATH" }

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $existing) {
    Write-Host "Service $ServiceName not installed, nothing to do"
    return
}

if ($existing.Status -ne 'Stopped') {
    & $nssm.Source stop $ServiceName confirm
    if ($LASTEXITCODE -ne 0) { throw "nssm stop $ServiceName failed with exit code $LASTEXITCODE" }
}
& $nssm.Source remove $ServiceName confirm
if ($LASTEXITCODE -ne 0) { throw "nssm remove $ServiceName failed with exit code $LASTEXITCODE" }
Write-Host "Removed $ServiceName"
