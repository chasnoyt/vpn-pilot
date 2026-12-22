# Regression checks for scripts\personal-data-check.ps1 and scripts\lib\site.ps1. The gate is
# exercised with throw-away denylists, never the real (personal) one. Runs under Windows
# PowerShell 5.1 and PowerShell 7. ASCII only.
$ErrorActionPreference = 'Stop'
$gate = Join-Path $PSScriptRoot '..\personal-data-check.ps1'
$scratch = Join-Path $PSScriptRoot ('..\..\.build\personal-data-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
$savedSite = $env:VPN_PILOT_SITE
$savedDeny = $env:VPN_PILOT_PERSONAL_DENYLIST
try {
    $env:VPN_PILOT_PERSONAL_DENYLIST = $null

    # --- 1. a token that tracked code carries must fail the gate (positive control) -------
    # The module name stands as a whole token in go.mod and every import path. (Tokens match
    # whole: "TestSmoke_" never would - it is always followed by the rest of a test name.)
    $deny = Join-Path $scratch 'deny-hit.txt'
    [IO.File]::WriteAllText($deny, "# control`nsingbox-watchdog`n")
    & $gate -DenylistPath $deny 6>$null
    if ($LASTEXITCODE -ne 1) { throw "Gate missed a token present in tracked code (exit $LASTEXITCODE)" }
    Write-Host 'PASS a known token fails the gate'

    # --- 2. an absent token passes ---------------------------------------------------------
    $deny = Join-Path $scratch 'deny-miss.txt'
    [IO.File]::WriteAllText($deny, [guid]::NewGuid().ToString('N'))
    & $gate -DenylistPath $deny | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Gate failed on an absent token (exit $LASTEXITCODE)" }
    Write-Host 'PASS an absent token passes'

    # --- 3. no denylist: skipped, unless -Require -------------------------------------------
    $env:VPN_PILOT_SITE = Join-Path $scratch 'empty-site'
    & $gate | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Missing denylist was not a skip' }
    & $gate -Require | Out-Null
    if ($LASTEXITCODE -ne 2) { throw 'Missing denylist with -Require did not fail' }
    Write-Host 'PASS missing denylist skips, -Require fails'

    # --- 4. site pack lookup: VPN_PILOT_SITE wins, keys and defaults ------------------------
    . (Join-Path $PSScriptRoot '..\lib\site.ps1')
    $site = Join-Path $scratch 'site'
    New-Item -ItemType Directory -Force -Path $site | Out-Null
    [IO.File]::WriteAllText((Join-Path $site 'site.json'), '{ "home_tag": "home", "corp_public_hosts": ["www.corp.example"] }')
    $env:VPN_PILOT_SITE = $site
    $repo = Join-Path $scratch 'repo'
    if ((Get-PilotSiteFile $repo) -ne (Join-Path ([IO.Path]::GetFullPath($site)) 'site.json')) { throw 'VPN_PILOT_SITE not honoured' }
    if ((Get-PilotSite -RepoRoot $repo -Require @('home_tag')).home_tag -ne 'home') { throw 'site value misread' }
    if (@(Get-PilotSiteValue -RepoRoot $repo -Key 'corp_public_hosts').Count -ne 1) { throw 'array value misread' }
    if ((Get-PilotSiteValue -RepoRoot $repo -Key 'absent' -Default 'dflt') -ne 'dflt') { throw 'default not used' }
    $threw = $false
    try { Get-PilotSite -RepoRoot $repo -Require @('dc_tag') | Out-Null } catch { $threw = $_.Exception.Message -match "missing 'dc_tag'" }
    if (-not $threw) { throw 'missing required key not reported by name' }
    $env:VPN_PILOT_SITE = $null
    if ((Get-PilotSiteDir $repo) -ne (Join-Path $repo 'site.local')) { throw 'default site dir is not <repo>\site.local' }
    Write-Host 'PASS site pack lookup, required keys, defaults'
} finally {
    $env:VPN_PILOT_SITE = $savedSite
    $env:VPN_PILOT_PERSONAL_DENYLIST = $savedDeny
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
