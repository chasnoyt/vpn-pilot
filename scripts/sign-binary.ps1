<#
.SYNOPSIS
Sign one or more .exe files with the local dev CodeSigning cert.

.DESCRIPTION
Looks up the cert by FriendlyName (default "VpnPilotDevCodeSigning") and
applies Set-AuthenticodeSignature to each path. Used by build.ps1 to sign
watchdog.exe after `go build`, and by fetch-singbox.ps1 to sign the
downloaded sing-box.exe.

Idempotent: if a binary is already validly signed by this cert, it is
re-signed (cheap and consistent — re-signing replaces the cert reference,
which is what you want after `sign-setup.ps1 -Force`).

Fail-soft by default: if the cert is missing, prints a hint and exits 0
(don't break builds for devs who haven't run sign-setup yet). Pass -Strict
to fail with exit 1 instead.

.PARAMETER Path
One or more .exe paths.

.PARAMETER FriendlyName
Cert FriendlyName. Default "VpnPilotDevCodeSigning".

.PARAMETER Strict
Exit 1 if the cert is missing or signing fails. Default: warn and exit 0.

.EXAMPLE
.\scripts\sign-binary.ps1 .\bin\watchdog.exe

.EXAMPLE
.\scripts\sign-binary.ps1 .\bin\watchdog.exe .\bin\sing-box\sing-box.exe -Strict
#>
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $Path,

    [string] $FriendlyName = "VpnPilotDevCodeSigning",

    [switch] $Strict
)

$ErrorActionPreference = "Stop"

# The Cert: drive and Set-AuthenticodeSignature both come from
# Microsoft.PowerShell.Security. Run as `task build` -> powershell.exe
# build.ps1 -> this script, the module was not loaded and every build since
# b244 shipped unsigned ("Cannot find drive. A drive with the name 'Cert'
# does not exist", 2026-10-02), while a direct powershell.exe had the drive.
# Load it explicitly; on Windows PowerShell by its own path, so a pwsh 7
# PSModulePath inherited from the caller cannot hand it the wrong copy.
if (-not (Get-PSDrive -Name Cert -ErrorAction SilentlyContinue)) {
    $securityModule = 'Microsoft.PowerShell.Security'
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $securityModule = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
    }
    Import-Module $securityModule -ErrorAction SilentlyContinue
}

$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.FriendlyName -eq $FriendlyName } |
    Sort-Object -Property NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {
    $msg = "[sign-binary] cert '$FriendlyName' not found in Cert:\CurrentUser\My. Run scripts\sign-setup.ps1 once."
    if ($Strict) {
        Write-Error $msg
        exit 1
    }
    Write-Warning $msg
    exit 0
}

$failed = 0
foreach ($p in $Path) {
    if (-not (Test-Path $p)) {
        Write-Warning "[sign-binary] skip: $p (not found)"
        $failed++
        continue
    }
    # Try a timestamped signature first. The RFC3161 timestamp POST goes through
    # the WinINET system proxy; on this stack Karing sets that to its SOCKS5 port
    # (127.0.0.1:3067) as a generic HTTP proxy, so the POST gets a SOCKS
    # handshake back -> 0x80072F76 (ERROR_HTTP_HEADER_NOT_FOUND) and a non-Valid
    # status -- WITHOUT throwing. So a non-Valid status, not just an exception,
    # must fall back to an untimestamped signature. That is fine for a dev cert
    # re-signed on every build (timestamps only matter past cert expiry).
    $sig = $null
    try {
        $sig = Set-AuthenticodeSignature -FilePath $p -Certificate $cert `
            -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com" `
            -ErrorAction Stop
    } catch {
        $sig = $null
    }
    if ($null -ne $sig -and $sig.Status -eq 'Valid') {
        Write-Host "[sign-binary] signed (timestamped): $p" -ForegroundColor Green
        continue
    }

    # Timestamp failed (exception or non-Valid status) -> sign without it.
    try {
        $sig = Set-AuthenticodeSignature -FilePath $p -Certificate $cert `
            -HashAlgorithm SHA256 -ErrorAction Stop
        if ($sig.Status -eq 'Valid') {
            Write-Host "[sign-binary] signed (no timestamp; timestamp proxy unavailable): $p" -ForegroundColor Green
        } else {
            Write-Warning "[sign-binary] signed but status=$($sig.Status): $p ($($sig.StatusMessage))"
            $failed++
        }
    } catch {
        Write-Warning "[sign-binary] FAILED to sign $p : $($_.Exception.Message)"
        $failed++
    }
}

if ($failed -gt 0 -and $Strict) {
    exit 1
}
exit 0
