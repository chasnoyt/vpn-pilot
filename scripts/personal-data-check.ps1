#Requires -Version 5.1
<#
.SYNOPSIS
  Fail when a tracked file carries a personal token (B151): the owner's names, hosts,
  addresses, paths - whatever the external denylist lists.

.DESCRIPTION
  The repository stays generic: the values of one installation live in the site pack
  (scripts\lib\site.ps1), never in tracked files. This check holds that line. The denylist is
  itself personal and therefore outside git:
    -DenylistPath, else $env:VPN_PILOT_PERSONAL_DENYLIST, else <site pack>\denylist.txt
  Grammar as in scripts\release-content-check.ps1: one case-sensitive whole token per line,
  blank lines and # comments ignored. No denylist = skipped with a warning (exit 0), unless
  -Require.

  Scope 'code' (default): Go sources and tests, scripts, bin\*.ps1, the shipped examples, CI.
  Scope 'all': every file. Documentation still carries the owner's case history (B151, later
  stage), so 'all' is a report, not yet a gate.

  A hit in a tracked file fails (exit 1). A hit in an untracked, not ignored file is a warning:
  `git add .` would commit it. Output names the file and the denylist line only, never a
  token or a matched line. ASCII only: PS 5.1 reads a BOM-less .ps1 as ANSI.

.EXAMPLE
  .\scripts\personal-data-check.ps1
.EXAMPLE
  .\scripts\personal-data-check.ps1 -Scope all
#>
[CmdletBinding()]
param(
    [ValidateSet('code', 'all')] [string] $Scope = 'code',
    [string] $DenylistPath,
    [switch] $Require
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'release-content-check.ps1')
. (Join-Path $PSScriptRoot 'lib\site.ps1')

if (-not $DenylistPath) { $DenylistPath = $env:VPN_PILOT_PERSONAL_DENYLIST }
if (-not $DenylistPath) { $DenylistPath = Join-Path (Get-PilotSiteDir $RepoRoot) 'denylist.txt' }
if (-not (Test-Path -LiteralPath $DenylistPath -PathType Leaf)) {
    if ($Require) { Write-Host "[personal] no denylist at $DenylistPath" -ForegroundColor Red; exit 2 }
    Write-Host "[personal] skipped: no denylist at $DenylistPath (or set VPN_PILOT_PERSONAL_DENYLIST)" -ForegroundColor Yellow
    exit 0
}
$entries = @(Read-ReleaseDenylist $DenylistPath)

$CodeRe = '^(cmd|internal|scripts|site\.example|\.github)/|^bin/[^/]+\.ps1$|^(config\.example\.yaml|Taskfile\.yml|go\.mod|\.codex/config\.example\.toml)$'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Get-RepoFiles([string[]] $GitArgs) {
    $out = & git -C $RepoRoot -c core.quotepath=off ls-files @GitArgs
    if ($LASTEXITCODE -ne 0) { throw '[personal] git ls-files failed' }
    return @($out | Where-Object { $_ })
}

function Test-Files([string[]] $Files, [string] $Kind) {
    $n = 0
    foreach ($rel in $Files) {
        if ($Scope -eq 'code' -and $rel -notmatch $CodeRe) { continue }
        $full = Join-Path $RepoRoot $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }   # deleted in the worktree
        $text = [IO.File]::ReadAllText($full, $utf8)
        foreach ($e in $entries) {
            try {
                $hit = $e.Matcher.IsMatch($rel) -or (Test-ReleaseToken $e.Matcher $text)
            } catch {
                throw "[personal] scan failed: file=$rel denylist-line=$($e.Line)"
            }
            if ($hit) {
                Write-Host "[personal] $Kind file=$rel denylist-line=$($e.Line)"
                $n++
            }
        }
    }
    return $n
}

$tracked = Get-RepoFiles @('--cached')
$untracked = Get-RepoFiles @('--others', '--exclude-standard')
$bad = Test-Files $tracked 'tracked'
$risk = Test-Files $untracked 'untracked (would be committed by git add .)'

Write-Host ("[personal] scope={0}: {1} tracked hit(s), {2} untracked hit(s), {3} denylist token(s)" -f $Scope, $bad, $risk, $entries.Count)
if ($bad -gt 0) { exit 1 }
exit 0
