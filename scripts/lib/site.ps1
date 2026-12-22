# Site pack: the values that belong to one installation - hosts, addresses, corp names, own
# list additions - kept out of the repository so the scripts stay generic.
# Dot-source: . (Join-Path $PSScriptRoot 'lib\site.ps1'). ASCII only (PS 5.1 reads ANSI).
#
# Where the pack is, first hit wins:
#   1. $env:VPN_PILOT_SITE    a directory anywhere (a private repo, an encrypted or synced folder)
#   2. <repo>\site.local\     the gitignored default
# site.json in it holds the keys; site.example\site.json in the repo documents every key with
# documentation addresses (RFC 5737, corp.example). Until 2026-10-30 the file was
# scripts\ru-exit.site.json; it is still read when the pack has no site.json.

function Get-PilotSiteDir {
    param([string] $RepoRoot)
    if ($env:VPN_PILOT_SITE) { return [IO.Path]::GetFullPath($env:VPN_PILOT_SITE) }
    return (Join-Path $RepoRoot 'site.local')
}

function Get-PilotSiteFile {
    param([string] $RepoRoot)
    $f = Join-Path (Get-PilotSiteDir $RepoRoot) 'site.json'
    if (Test-Path -LiteralPath $f -PathType Leaf) { return $f }
    $legacy = Join-Path $RepoRoot 'scripts\ru-exit.site.json'
    if (Test-Path -LiteralPath $legacy -PathType Leaf) { return $legacy }
    return $f   # where it is expected, for the message
}

function Read-PilotSiteJson {
    param([string] $Path)
    # ReadAllText, not Get-Content: PS 5.1 would decode a BOM-less UTF-8 file as ANSI.
    return ([IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false))) | ConvertFrom-Json)
}

# The site values; every key in Require must be non-empty. Tag prefixes the messages.
function Get-PilotSite {
    param([string] $RepoRoot, [string] $SiteFile, [string[]] $Require = @(), [string] $Tag = 'site')
    if (-not $SiteFile) { $SiteFile = Get-PilotSiteFile $RepoRoot }
    if (-not (Test-Path -LiteralPath $SiteFile -PathType Leaf)) {
        throw "[$Tag] site file not found: $SiteFile - copy site.example\site.json there (or point VPN_PILOT_SITE at your site directory) and fill in your values"
    }
    $s = Read-PilotSiteJson $SiteFile
    foreach ($k in $Require) {
        if ($null -eq $s.$k -or "$($s.$k)" -eq '') { throw "[$Tag] $SiteFile is missing '$k' (see site.example\site.json)" }
    }
    return $s
}

# One optional value: the site's, when the file exists and has the key; otherwise Default.
function Get-PilotSiteValue {
    param([string] $RepoRoot, [string] $Key, $Default = $null)
    $f = Get-PilotSiteFile $RepoRoot
    if (Test-Path -LiteralPath $f -PathType Leaf) {
        $s = Read-PilotSiteJson $f
        if ($null -ne $s.$Key -and "$($s.$Key)" -ne '') { return $s.$Key }
    }
    return $Default
}
