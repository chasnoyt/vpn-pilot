<#
.SYNOPSIS
One-time setup of a self-signed code-signing certificate for vpn-pilot binaries.

.DESCRIPTION
SimpleWall (and Windows SmartScreen) flag unsigned binaries on every rebuild.
This script creates a self-signed CodeSigning cert under the user's personal
store and installs it into Trusted Root Certification Authorities (CurrentUser
scope only — does NOT touch LocalMachine). Subsequent `Set-AuthenticodeSignature`
calls produce signatures that the OS trusts.

Idempotent: if a cert with FriendlyName "VpnPilotDevCodeSigning" already
exists (and is not expired), this script does nothing. Pass -Force to
regenerate.

.PARAMETER FriendlyName
The cert's FriendlyName. Default "VpnPilotDevCodeSigning". Don't change
unless you know what you're doing — sign-binary.ps1 looks it up by this.

.PARAMETER YearsValid
Validity period. Default 1 year — short enough that an undetected key
compromise has a small window. Re-running sign-setup.ps1 near expiry
recreates and re-trusts a fresh cert.

.PARAMETER Exportable
Make the private key exportable (Export-PfxCertificate works). Default
FALSE — non-exportable raises the bar for key extraction (no
Export-PfxCertificate; an attacker needs LSASS-level access). Trade-off:
no backup possible — Windows reinstall = run sign-setup.ps1 again and
re-sign everything.

.PARAMETER Force
Delete existing cert (same FriendlyName) from both stores and recreate.

.EXAMPLE
.\scripts\sign-setup.ps1
Creates the cert if missing. No-op if already present and valid.

.EXAMPLE
.\scripts\sign-setup.ps1 -Force
Recreate (existing signatures made with the old cert will become untrusted).

.EXAMPLE
.\scripts\sign-setup.ps1 -Force -Exportable
Recreate with an exportable private key (for backup / multi-machine).
#>
param(
    [string] $FriendlyName = "VpnPilotDevCodeSigning",
    [int]    $YearsValid   = 1,
    [switch] $Exportable,
    [switch] $Force
)

$ErrorActionPreference = "Stop"

function Get-DevCert {
    param([string] $Name)
    return Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.FriendlyName -eq $Name } |
        Sort-Object -Property NotAfter -Descending |
        Select-Object -First 1
}

function Remove-DevCert {
    param([string] $Name)
    # Cert:\CurrentUser\My — Remove-Item works fine here (no Windows UI guard)
    Get-ChildItem 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue |
        Where-Object { $_.FriendlyName -eq $Name } |
        ForEach-Object {
            Write-Host "[sign-setup] removing cert $($_.Thumbprint) from Cert:\CurrentUser\My" -ForegroundColor DarkGray
            Remove-Item -Path $_.PSPath -Force
        }
    # Cert:\CurrentUser\Root — Remove-Item triggers Windows UI confirmation
    # (which fails in non-interactive PowerShell). Use the X509Store API
    # directly — same back door we use to Add().
    $rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new("Root", "CurrentUser")
    $rootStore.Open("ReadWrite")
    try {
        $toRemove = $rootStore.Certificates | Where-Object { $_.FriendlyName -eq $Name }
        foreach ($c in $toRemove) {
            Write-Host "[sign-setup] removing cert $($c.Thumbprint) from Cert:\CurrentUser\Root" -ForegroundColor DarkGray
            $rootStore.Remove($c)
        }
    } finally {
        $rootStore.Close()
    }
}

if ($Force) {
    Write-Host "[sign-setup] -Force given: removing any existing '$FriendlyName' cert" -ForegroundColor Yellow
    Remove-DevCert -Name $FriendlyName
}

$existing = Get-DevCert -Name $FriendlyName
if ($existing -and $existing.NotAfter -gt (Get-Date).AddDays(30)) {
    Write-Host "[sign-setup] cert '$FriendlyName' already exists (thumbprint=$($existing.Thumbprint), expires=$($existing.NotAfter.ToString('yyyy-MM-dd')))" -ForegroundColor Green
    Write-Host "[sign-setup] no action needed. Use -Force to recreate." -ForegroundColor DarkGray
    exit 0
}

$exportPolicy = if ($Exportable) { 'Exportable' } else { 'NonExportable' }
Write-Host "[sign-setup] creating self-signed CodeSigning cert (FriendlyName=$FriendlyName, $YearsValid year(s), key=$exportPolicy)..." -ForegroundColor Cyan
$cert = New-SelfSignedCertificate `
    -Subject "CN=$FriendlyName, OU=vpn-pilot dev, O=Local Dev Machine" `
    -Type CodeSigning `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -KeyUsage DigitalSignature `
    -KeyExportPolicy $exportPolicy `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -NotAfter (Get-Date).AddYears($YearsValid) `
    -FriendlyName $FriendlyName

Write-Host "[sign-setup] created: thumbprint=$($cert.Thumbprint)" -ForegroundColor Green

# Trust the cert (CurrentUser scope only — does not require admin)
$rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new("Root", "CurrentUser")
$rootStore.Open("ReadWrite")
try {
    $alreadyTrusted = $rootStore.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
    if (-not $alreadyTrusted) {
        $rootStore.Add($cert)
        Write-Host "[sign-setup] added to Trusted Root (CurrentUser)" -ForegroundColor Green
    }
} finally {
    $rootStore.Close()
}

Write-Host ""
Write-Host "[sign-setup] done. Subsequent builds will be auto-signed via sign-binary.ps1." -ForegroundColor Green
Write-Host "[sign-setup] to verify: Get-AuthenticodeSignature .\bin\watchdog.exe" -ForegroundColor DarkGray
