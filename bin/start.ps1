#Requires -Version 5.1
<#
.SYNOPSIS
    Wrapper-launcher for watchdog.exe that holds the Karing TUN adapter
    in Disabled state for the lifetime of the watchdog process.

.DESCRIPTION
    Recommended way to start watchdog.exe when a Karing-based profile is
    active. Disables the configured Karing TUN adapter before launching
    watchdog and re-enables it on exit (graceful, Ctrl+C, or window close).

    Hard-kill of this wrapper (taskkill /f, BSOD, power loss) is covered
    by the sidecar safety-net scheduled task — see install-karing-guard.ps1.

    See docs/dev/PLAN.KARING-TUN-GUARD.md (L1) for the full design.

.PARAMETER AdapterName
    Names of TUN adapters to disable for the lifetime of the watchdog
    session. Default is Karing's built-in adapter, but the parameter
    accepts a list — pass multiple names if more than one proxy-self-tun
    client (Karing / v2rayN / Hiddify / Throne) needs guarding in the
    same profile. Tunnel clients (AnyConnect / OpenVPN / AmneziaWG) must
    NEVER be added here — the wrapper does not validate this; that is
    the doctor's job.

.PARAMETER WatchdogExe
    Path to watchdog.exe. Default: watchdog.exe next to this script.

.PARAMETER ConfigPath
    Path to the config YAML passed to watchdog as --config. Default:
    config.yaml in the repo root (parent of this script's folder) — the
    single canonical config. bin/config.yaml is no longer read (B91).

.PARAMETER Language
    Use en for English or ru for the existing Russian interface. Without
    this option, watchdog uses VPN_PILOT_LANG or its build default.

.PARAMETER NoGuard
    Skip the Disable-NetAdapter step entirely. Useful for debugging the
    wrapper itself, or when launching watchdog without a Karing profile.

.PARAMETER NoPicker
    No config menu anywhere: this wrapper resolves the last proven config
    silently and passes --no-pick, so watchdog starts straight into it.
    Used by scripts\restart.ps1 and by unattended launches.

.PARAMETER LegacyPicker
    Restore the pre-2026-09-05 console prompt in this wrapper (shown before
    the UAC elevation) and turn the in-app startup menu off. For terminals
    where the TUI cannot run.

.PARAMETER PickTimeoutSeconds
    Countdown of the legacy console prompt. The in-app menu has its own
    (watchdog --pick-timeout, default 10s).

.EXAMPLE
    .\start.ps1
    Default usage. Runs watchdog.exe in this folder; guards the default
    Karing adapter name.

.EXAMPLE
    .\start.ps1 -AdapterName "Karing TUN" -NoGuard
    Override adapter name and skip the disable step.

.EXAMPLE
    .\start.ps1 -AdapterName "Karing TUN Network Adapter","v2rayN TUN"
    Guard two proxy-self-tun adapters in one session.
#>

[CmdletBinding()]
param(
    [string[]]$AdapterName = @("Karing TUN Network Adapter"),
    [string]$WatchdogExe = "",
    [string]$ConfigPath = "",
    [switch]$NoGuard,
    [switch]$NoPicker,
    [switch]$LegacyPicker,
    [int]$PickTimeoutSeconds = 10,
    [ValidateSet("en", "ru")]
    [string]$Language
)

# Was -ConfigPath supplied by the caller? Captured before any defaulting below, because
# the startup picker must only run when the caller did NOT pin a config. The elevated
# relaunch always passes -ConfigPath, so the picker is shown exactly once, pre-elevation.
$ConfigWasExplicit = $PSBoundParameters.ContainsKey('ConfigPath')

$ErrorActionPreference = "Stop"

if (-not $Language -and -not [string]::IsNullOrWhiteSpace($env:VPN_PILOT_LANG)) {
    $Language = $env:VPN_PILOT_LANG.Trim()
    if ($Language -notin @("en", "ru")) {
        throw "VPN_PILOT_LANG must be en or ru."
    }
}

# ----- Defensive terminal-mode reset on entry --------------------------
# If a previous watchdog session died ungracefully (Stop-Process -Force,
# panic, BSOD), the terminal may still have focus reporting / mouse
# tracking / bracketed paste enabled. Clear them BEFORE Bubble Tea starts
# so its own enable+teardown cycle has a known-good starting state.
# These disable sequences are no-ops if the modes were already off, so
# this is safe to send unconditionally.
try {
    [Console]::Write("`e[?1004l`e[?1003l`e[?1002l`e[?1000l`e[?1006l`e[?2004l`e[?25h`e[?1049l")
} catch {}

# ----- Paths -----------------------------------------------------------

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}

if ([string]::IsNullOrWhiteSpace($WatchdogExe)) {
    $WatchdogExe = Join-Path $ScriptDir "watchdog.exe"
}

try {
    $WatchdogExe = [System.IO.Path]::GetFullPath($WatchdogExe)
} catch {
    throw "Cannot resolve WatchdogExe path '$WatchdogExe': $($_.Exception.Message)"
}

if (-not (Test-Path -LiteralPath $WatchdogExe -PathType Leaf)) {
    throw "watchdog.exe not found at: $WatchdogExe"
}

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path (Split-Path -Parent $ScriptDir) "config.yaml"
}
try {
    $ConfigPath = [System.IO.Path]::GetFullPath($ConfigPath)
} catch {
    throw "Cannot resolve ConfigPath '$ConfigPath': $($_.Exception.Message)"
}

$LockFile = Join-Path $ScriptDir ".karing-tun-guard.lock"
$LogFile  = Join-Path $ScriptDir "karing-guard.log"

# ----- Logging ---------------------------------------------------------

function Write-GuardLog {
    param(
        [ValidateSet("DEBUG","INFO","WARN","ERROR")]
        [string]$Level,
        [string]$Message
    )
    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
    $line = "{0} {1,-5} wrapper: {2}" -f $ts, $Level, $Message
    Write-Host $line
    try {
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    } catch {
        Write-Host "  (log write failed: $($_.Exception.Message))" -ForegroundColor Yellow
    }
}

# ----- Startup config selection ---------------------------------------
#
# Routing rules in vpn-pilot are global, not per-profile, so "travel mode" is a whole
# config file rather than a profile. Since 2026-09-05 the CHOICE lives inside the app:
# watchdog.exe shows a startup menu with aliases from bin/configs.json before it starts
# anything (internal/ui/config_picker.go). This wrapper only resolves a sane default to
# pass as --config, and keeps the unattended rules:
#   * resume the LAST SELECTED config (configs.json last.path). The stricter "last
#     verified" rule (2026-09-29, B149) had no working writer: watchdog.exe hands the TUI
#     over to Windows Terminal and the process this wrapper watches exits within seconds,
#     so last.verified_at stayed 0001 and every unattended restart silently came back on
#     config.yaml, which can be a profile without the exits the user had selected.
#     A config that dies on startup is visible (watchdog exits non-zero, doctor findings)
#     and is not made invisible by swapping the profile behind the user's back;
#   * a derived config whose exits (its "# pilot-probe:" list) are all silent at start is a
#     WARNING, not a reason to switch profiles: the pilot's own fail-closed guards and
#     per-client fallbacks own that state, and a silent swap to config.yaml loses the routing
#     the user chose;
#   * a --no-pick start records the config it launches as the selection, so the next
#     restart resumes it (the app records a selection only when its own menu ran).
# -LegacyPicker restores the old pre-elevation console prompt (and turns the in-app menu
# off) for terminals where the TUI cannot run.
# ASCII only in this file: PS 5.1 reads BOM-less .ps1 as the ANSI codepage.

$RepoRoot     = Split-Path -Parent $ScriptDir
$ConfigsFile  = Join-Path $ScriptDir "configs.json"
$LastCfgFile  = Join-Path $ScriptDir ".last-config.json"   # pre-2026-09-05 state file
$HomeConfig   = Join-Path $RepoRoot "config.yaml"

# Returns the config to resume unattended: the last selection from configs.json
# (verified or not - see the note above), else the legacy state file, else "".
function Test-VerifiedConfigStamp {
    param($Value)
    if ($null -eq $Value) { return $false }
    try {
        $stamp = if ($Value -is [datetime]) { [datetimeoffset]$Value } else {
            [datetimeoffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture)
        }
        return $stamp -gt [datetimeoffset]'2000-01-01T00:00:00Z'
    } catch { return $false }
}

function Get-LastGoodConfig {
    try {
        if (Test-Path -LiteralPath $ConfigsFile) {
            $j = Get-Content -LiteralPath $ConfigsFile -Raw | ConvertFrom-Json
            if ($j.last -and $j.last.path) {
                if (Test-Path -LiteralPath $j.last.path -PathType Leaf) {
                    $trust = if (Test-VerifiedConfigStamp $j.last.verified_at) { "verified" } else { "selected, not verified" }
                    Write-GuardLog INFO "last config from configs.json ($trust): $($j.last.path)"
                    return [string]$j.last.path
                }
                Write-GuardLog WARN "configs.json last.path is missing on disk: $($j.last.path)"
            }
        }
    } catch {}
    try {
        if (Test-Path -LiteralPath $LastCfgFile) {
            $j = Get-Content -LiteralPath $LastCfgFile -Raw | ConvertFrom-Json
            if ($j.path -and (Test-Path -LiteralPath $j.path -PathType Leaf)) { return [string]$j.path }
        }
    } catch {}
    return ""
}

# Records the config a --no-pick start launches as configs.json "last", the way the app
# does when its own menu picks (configset.MarkSelected). Text surgery on the "last" object
# only: ConvertTo-Json would rewrite the dates the Go side wrote (PS 5.1 emits \/Date()\/)
# and reorder the rest. verified_at stays zero - nothing on this path proves a start.
function Save-ConfigSelection {
    param([string]$Path)
    try {
        $now = [datetimeoffset]::Now.ToString('o')
        $last = '"last": {' + "`n" +
            '    "path": ' + (ConvertTo-Json ([string]$Path)) + ",`n" +
            '    "selected_at": "' + $now + "`",`n" +
            '    "verified_at": "0001-01-01T00:00:00Z"' + "`n" +
            '  }'
        if (Test-Path -LiteralPath $ConfigsFile) {
            $raw = [IO.File]::ReadAllText($ConfigsFile)
            $re  = New-Object System.Text.RegularExpressions.Regex('"last"\s*:\s*\{[^{}]*\}')
            if ($re.IsMatch($raw)) {
                $new = $re.Replace($raw, $last.Replace('$', '$$'), 1)
            } else {
                $new = [regex]::Replace($raw, '\}\s*$', (",`n  " + $last + "`n}"))
            }
        } else {
            $new = '{' + "`n" + '  "version": 1,' + "`n" + '  "configs": [],' + "`n  " + $last + "`n}`n"
        }
        $tmp = $ConfigsFile + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        try {
            [IO.File]::WriteAllText($tmp, $new, [Text.UTF8Encoding]::new($false))
            if (Test-Path -LiteralPath $ConfigsFile) {
                [IO.File]::Replace($tmp, $ConfigsFile, [System.Management.Automation.Language.NullString]::Value)
            } else {
                Move-Item -LiteralPath $tmp -Destination $ConfigsFile
            }
        } finally {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        }
        Write-GuardLog INFO "configs.json last.path recorded: $Path"
    } catch {
        Write-GuardLog WARN "could not record the selection in configs.json: $($_.Exception.Message)"
    }
}

# Derived configs: a generator script stamps the config it builds from another one with
# comment lines (contract: scripts\lib\pilot-markers.ps1; cmd/watchdog/run.go reads the same
# lines for the in-app menu). The launcher knows no generator by name:
#   # pilot-derived-from: config.yaml              source, relative to the derived file
#   # pilot-rebuild: scripts\<gen>.ps1 -Opt value   R reruns it with -Path <src> -OutPath <self>
#   # pilot-probe: host:port host:port             exits probed before an unattended start
function Get-ConfigMarker {
    param([string]$Path, [string]$Name)
    $m = Select-String -LiteralPath $Path -Pattern ('^\s*#\s*' + [regex]::Escape($Name) + ':\s*(\S.*?)\s*$') -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($m) { return $m.Matches[0].Groups[1].Value }
    return ''
}

# Every config*.yaml next to config.yaml that carries a pilot-derived-from stamp, in ordinal
# name order (Sort-Object is culture-aware and orders '-' differently in 5.1 and 7; the in-app
# menu lists them in Go's byte order).
function Get-DerivedConfigs {
    $dir = Split-Path -Parent $HomeConfig
    $files = @(Get-ChildItem -LiteralPath $dir -File -Filter 'config*.yaml' -ErrorAction SilentlyContinue)
    $names = [string[]]@($files | ForEach-Object { $_.Name })
    [Array]::Sort($names, [StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $names) {
        $f = $files | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($f.Extension -ne '.yaml' -or $f.Name -eq 'config.example.yaml') { continue }
        $from = Get-ConfigMarker -Path $f.FullName -Name 'pilot-derived-from'
        if (-not $from) { continue }
        if (-not [IO.Path]::IsPathRooted($from)) { $from = Join-Path $f.DirectoryName $from }
        @{ Path = $f.FullName; Label = $f.Name; From = $from; Rebuild = (Get-ConfigMarker -Path $f.FullName -Name 'pilot-rebuild') }
    }
}

# TCP-connects each endpoint of the config's "# pilot-probe:" list. Returns $true if ANY
# answers, and $true when the config has no list (nothing to probe).
# Only meaningful while sing-box is down: with the TUN up, sing-box completes the local
# TCP handshake itself and every probe would report success (a known trap on this stack).
function Test-ExitReachable {
    param([string]$Path, [int]$TimeoutMs = 2500)
    $tun = Get-NetAdapter -Name "singbox-master-tun" -ErrorAction SilentlyContinue
    if ($tun -and $tun.Status -eq "Up") {
        Write-GuardLog WARN "exit probe skipped: sing-box TUN is still up, TCP probes would be fiction"
        return $true
    }
    $list = Get-ConfigMarker -Path $Path -Name 'pilot-probe'
    if (-not $list) { return $true }   # no probe list: nothing to probe
    foreach ($ep in ($list -split '\s+')) {
        $parts = $ep -split ':'
        if ($parts.Count -ne 2) { continue }
        $tcp = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $tcp.BeginConnect($parts[0], [int]$parts[1], $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
                $tcp.EndConnect($ar)
                Write-GuardLog INFO "exit probe: $ep reachable"
                return $true
            }
        } catch {
        } finally { $tcp.Close() }
        Write-GuardLog INFO "exit probe: $ep silent"
    }
    return $false
}

# The local rule-set lists' manifest, bin\sing-box\geo-rulesets.json, written by their
# updater: "updatedAt", and "updater" = the script that refreshes them. A stale list silently
# stops matching new ranges and domains, so the age belongs in front of the user at the moment
# a derived config is chosen.
function Get-RuleSetManifest {
    $man = Join-Path $ScriptDir "sing-box\geo-rulesets.json"
    try {
        if (Test-Path -LiteralPath $man) { return (Get-Content -LiteralPath $man -Raw | ConvertFrom-Json) }
    } catch {}
    return $null
}

function Get-GeoAgeDays {
    $j = Get-RuleSetManifest
    if ($j -and $j.updatedAt) { return [math]::Round(((Get-Date) - [datetime]$j.updatedAt).TotalDays, 0) }
    return -1
}

# A script named by a marker or the manifest runs only if it is a .ps1 under <repo>\scripts.
function Resolve-RepoScript {
    param([string]$Relative)
    if (-not $Relative) { return '' }
    $root = [IO.Path]::GetFullPath((Join-Path $RepoRoot 'scripts')).TrimEnd('\') + '\'
    try { $full = [IO.Path]::GetFullPath((Join-Path $RepoRoot $Relative)) } catch { return '' }
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { return '' }
    if ([IO.Path]::GetExtension($full) -ne '.ps1') { return '' }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return '' }
    return $full
}

function Update-GeoRuleSets {
    $j = Get-RuleSetManifest
    $upd = ''
    if ($j) { $upd = Resolve-RepoScript ([string]$j.updater) }
    if (-not $upd) {
        Write-GuardLog WARN "cannot update rule-set lists: the manifest names no updater under scripts\"
        return
    }
    Write-Host ""
    try { & $upd } catch { Write-GuardLog WARN "rule-set update failed: $($_.Exception.Message)" }
}

# Reruns the generator a derived config names in "# pilot-rebuild:", adding -Path <source>
# -OutPath <derived>. Options are "-Name value" or a bare "-Switch"; they go in as a hashtable
# splat, because array splatting binds them positionally.
function Invoke-DerivedRebuild {
    param($Derived)
    $parts = @($Derived.Rebuild -split '\s+' | Where-Object { $_ })
    $gen = ''
    if ($parts.Count) { $gen = Resolve-RepoScript $parts[0] }
    if (-not $gen) {
        Write-GuardLog WARN "cannot rebuild $($Derived.Label): its pilot-rebuild names no script under scripts\"
        return $false
    }
    $named = @{}
    $i = 1
    while ($i -lt $parts.Count) {
        $name = $parts[$i]
        if ($name -notlike '-?*') {
            Write-GuardLog WARN "cannot rebuild $($Derived.Label): unexpected '$name' in pilot-rebuild"
            return $false
        }
        if ($i + 1 -lt $parts.Count -and $parts[$i + 1] -notlike '-?*') {
            $named[$name.Substring(1)] = $parts[$i + 1]; $i += 2
        } else {
            $named[$name.Substring(1)] = $true; $i++
        }
    }
    $named['Path'] = $Derived.From
    $named['OutPath'] = $Derived.Path
    Write-Host "  rebuilding $($Derived.Label) from $(Split-Path -Leaf $Derived.From) ..."
    try {
        $global:LASTEXITCODE = 0
        & $gen @named | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "$(Split-Path -Leaf $gen) exit $LASTEXITCODE" }
        Write-GuardLog INFO "derived config rebuilt: $($Derived.Path)"
        return $true
    } catch {
        Write-GuardLog WARN "rebuild failed: $($_.Exception.Message)"
        return $false
    }
}

function Select-StartupConfig {
    param([string]$Fallback)

    $choices = @()
    $derived = @(Get-DerivedConfigs)
    if (Test-Path -LiteralPath $HomeConfig -PathType Leaf) {
        $choices += @{ Key = "1"; Path = $HomeConfig; Label = "config.yaml"; Note = "base config" }
    }
    foreach ($d in $derived) {
        if ($choices.Count -ge 9) { break }   # one key per choice
        $note = "derived from $(Split-Path -Leaf $d.From)"
        $s = Get-Item -LiteralPath $d.From -ErrorAction SilentlyContinue
        $t = Get-Item -LiteralPath $d.Path -ErrorAction SilentlyContinue
        if ($s -and $t -and $s.LastWriteTime -gt $t.LastWriteTime) {
            $days = [math]::Round(($s.LastWriteTime - $t.LastWriteTime).TotalDays, 1)
            $note += " -- STALE by $days d"
            if ($d.Rebuild) { $note += ", press R to rebuild" }
        }
        $choices += @{ Key = "$($choices.Count + 1)"; Path = $d.Path; Label = $d.Label; Note = $note }
    }

    $lastGood = Get-LastGoodConfig
    if (-not $lastGood) { $lastGood = $Fallback }
    # Nothing to choose from here, but the last selection still wins: a config picked in the
    # app's own menu need not be config.yaml or a derived one.
    if ($choices.Count -le 1) { return $lastGood }

    # The console prompt is now opt-in: the app's own startup menu owns the choice,
    # and two menus in a row (one before UAC, one after) would be worse than either.
    $interactive = [bool]$LegacyPicker
    try {
        if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) { $interactive = $false }
    } catch { $interactive = $false }
    if ($NoPicker) { $interactive = $false }

    # No prompt (restart, service, redirected stdin): resume the last config. A silent exit
    # is logged, never acted on - swapping to config.yaml here is what turned a routine
    # restart into "the pilot runs, nothing is routed" (2026-09-29).
    if (-not $interactive) {
        if (-not (Test-ExitReachable -Path $lastGood)) {
            Write-GuardLog WARN "no-prompt start: '$lastGood' has no reachable exit right now; starting it anyway (the pilot's fail-closed guards take it from here)"
        }
        Write-GuardLog INFO "no-prompt start; using last config: $lastGood"
        return $lastGood
    }

    $rebuildable = @($derived | Where-Object { $_.Rebuild })
    $man = Get-RuleSetManifest
    $canUpdate = $derived.Count -gt 0 -and $man -and (Resolve-RepoScript ([string]$man.updater))

    Write-Host ""
    Write-Host "Select configuration ($PickTimeoutSeconds s, Enter = default):" -ForegroundColor Cyan
    foreach ($c in $choices) {
        $mark = if ($c.Path -eq $lastGood) { " [last good]" } else { "" }
        Write-Host ("  {0}) {1,-22} {2}{3}" -f $c.Key, $c.Label, $c.Note, $mark)
    }
    if ($rebuildable.Count) {
        Write-Host ("  R) rebuild {0} from its source" -f (($rebuildable | ForEach-Object { $_.Label }) -join ', '))
    }
    if ($canUpdate) {
        $geoAge = Get-GeoAgeDays
        if ($geoAge -lt 0) {
            Write-Host "  G) update rule-set lists (never updated)" -ForegroundColor Yellow
        } elseif ($geoAge -gt 14) {
            Write-Host ("  G) update rule-set lists ({0} days old)" -f $geoAge) -ForegroundColor Yellow
        } else {
            Write-Host ("  G) update rule-set lists ({0} days old)" -f $geoAge)
        }
    }
    Write-Host ""

    $deadline = (Get-Date).AddSeconds($PickTimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $left = [int][math]::Ceiling(($deadline - (Get-Date)).TotalSeconds)
        Write-Host ("`r  default in {0,2}s -> {1}   " -f $left, (Split-Path -Leaf $lastGood)) -NoNewline
        if ($Host.UI.RawUI.KeyAvailable) {
            $k = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
            $ch = "$($k.Character)".ToUpper()
            Write-Host ""
            if ($ch -eq "R" -and $rebuildable.Count) {
                foreach ($d in $rebuildable) {
                    if (Invoke-DerivedRebuild $d) { Write-Host "  rebuilt $($d.Label)." -ForegroundColor Green }
                }
                return (Select-StartupConfig -Fallback $Fallback)
            }
            if ($ch -eq "G" -and $canUpdate) {
                Update-GeoRuleSets
                return (Select-StartupConfig -Fallback $Fallback)
            }
            $hit = $choices | Where-Object { $_.Key -eq $ch } | Select-Object -First 1
            if ($hit) {
                Write-GuardLog INFO "config chosen interactively: $($hit.Path)"
                return $hit.Path
            }
            if ($k.VirtualKeyCode -eq 13) { break }   # Enter = accept the default
            Write-Host "  unknown key, keeping the countdown" -ForegroundColor Yellow
        }
        Start-Sleep -Milliseconds 200
    }
    Write-Host ""

    # Timeout / Enter: take the last config. A silent exit is shown and logged, not acted
    # on: the user had the menu to pick config.yaml and did not.
    if (-not (Test-ExitReachable -Path $lastGood)) {
        Write-GuardLog WARN "last config '$lastGood' has no reachable exit right now; starting it anyway"
        Write-Host "  no exit of the last config answers right now -- starting it anyway (pick 1 for config.yaml next time)" -ForegroundColor Yellow
    }
    Write-GuardLog INFO "timeout; using last config: $lastGood"
    return $lastGood
}

if (-not $ConfigWasExplicit) {
    $picked = Select-StartupConfig -Fallback $ConfigPath
    if ($picked -and (Test-Path -LiteralPath $picked -PathType Leaf)) {
        $ConfigPath = [System.IO.Path]::GetFullPath($picked)
    }
}

# ----- Admin check + self-elevation -----------------------------------

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-GuardLog INFO "not elevated; relaunching via UAC..."

    $argv = @("-NoProfile","-ExecutionPolicy","Bypass","-File","`"$($MyInvocation.MyCommand.Path)`"")
    if ($AdapterName -and $AdapterName.Count -gt 0) {
        # Pass list as comma-separated quoted entries — PowerShell binds
        # to [string[]] from "a","b",...
        $quoted = ($AdapterName | ForEach-Object { "`"$_`"" }) -join ","
        $argv += @("-AdapterName", $quoted)
    }
    if ($WatchdogExe)  { $argv += @("-WatchdogExe","`"$WatchdogExe`"") }
    if ($ConfigPath)   { $argv += @("-ConfigPath","`"$ConfigPath`"") }
    if ($Language)     { $argv += @("-Language", $Language) }
    if ($NoGuard)      { $argv += "-NoGuard" }
    # Menu policy must survive elevation: the elevated instance is the one that
    # launches watchdog.exe and therefore decides whether the in-app menu runs.
    if ($NoPicker)     { $argv += "-NoPicker" }
    if ($LegacyPicker) { $argv += "-LegacyPicker" }

    $exe = (Get-Process -Id $PID).Path  # current host (powershell.exe or pwsh.exe)
    if ([string]::IsNullOrWhiteSpace($exe)) {
        $exe = "powershell.exe"
    }

    try {
        Start-Process -FilePath $exe -ArgumentList $argv -Verb RunAs -WorkingDirectory $ScriptDir | Out-Null
    } catch {
        throw "Self-elevation failed: $($_.Exception.Message). Run this script from an elevated PowerShell session."
    }
    exit 0
}

Write-GuardLog INFO "elevated session: AdapterName=[$($AdapterName -join '; ')], WatchdogExe='$WatchdogExe', ConfigPath='$ConfigPath', NoGuard=$($NoGuard.IsPresent)"

# ----- Adapter helpers ------------------------------------------------

function Get-KaringAdapter {
    param([string]$Name)
    try {
        return Get-NetAdapter -Name $Name -IncludeHidden -ErrorAction Stop
    } catch {
        return $null
    }
}

function Disable-KaringAdapter {
    param([string]$Name)
    $adapter = Get-KaringAdapter -Name $Name
    if ($null -eq $adapter) {
        Write-GuardLog WARN "adapter '$Name' not found; nothing to disable. (Karing not installed yet, or adapter renamed?)"
        return $false
    }
    if ($adapter.Status -eq "Disabled") {
        Write-GuardLog INFO "adapter '$Name' already Disabled."
        return $true
    }
    try {
        $adapter | Disable-NetAdapter -Confirm:$false -ErrorAction Stop
        Write-GuardLog INFO "adapter '$Name' Disabled."
        return $true
    } catch {
        Write-GuardLog ERROR "Disable-NetAdapter failed for '$Name': $($_.Exception.Message)"
        return $false
    }
}

function Enable-KaringAdapter {
    param([string]$Name)
    $adapter = Get-KaringAdapter -Name $Name
    if ($null -eq $adapter) {
        Write-GuardLog WARN "adapter '$Name' not found at cleanup; cannot Enable."
        return
    }
    if ($adapter.Status -ne "Disabled") {
        Write-GuardLog INFO "adapter '$Name' is '$($adapter.Status)'; no Enable needed."
        return
    }
    try {
        $adapter | Enable-NetAdapter -Confirm:$false -ErrorAction Stop
        Write-GuardLog INFO "adapter '$Name' Enabled."
    } catch {
        Write-GuardLog ERROR "Enable-NetAdapter failed for '$Name': $($_.Exception.Message). Run manually: Enable-NetAdapter -Name '$Name' -Confirm:`$false"
    }
}

# ----- Lock file -----------------------------------------------------

function Write-LockFile {
    param(
        [int]$WatchdogPid,
        [string]$WatchdogPath,
        [string[]]$AdapterNames
    )
    $first = ""
    if ($AdapterNames -and $AdapterNames.Count -gt 0) {
        $first = $AdapterNames[0]
    }
    $payload = [ordered]@{
        schema        = 1
        watchdog_pid  = $WatchdogPid
        watchdog_path = $WatchdogPath
        started_at    = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
        # adapter_name kept for back-compat with schema-1 readers that only
        # know about the single-adapter form. New readers should prefer
        # adapter_names. Both populated; first entry of the list goes here.
        adapter_name  = $first
        adapter_names = @($AdapterNames)
        wrapper_pid   = $PID
    }
    $json = $payload | ConvertTo-Json -Depth 3
    [System.IO.File]::WriteAllText($LockFile, $json, [System.Text.UTF8Encoding]::new($false))
    Write-GuardLog INFO "lock written: $LockFile (watchdog_pid=$WatchdogPid, adapters=$($AdapterNames.Count))"
}

function Remove-LockFile {
    if (Test-Path -LiteralPath $LockFile) {
        try {
            Remove-Item -LiteralPath $LockFile -Force -ErrorAction Stop
            Write-GuardLog INFO "lock removed."
        } catch {
            Write-GuardLog WARN "lock removal failed: $($_.Exception.Message)"
        }
    }
}

# ----- Main flow -----------------------------------------------------

$disabledAdapters = New-Object System.Collections.Generic.List[string]

if ($NoGuard) {
    Write-GuardLog INFO "NoGuard set; skipping Disable-NetAdapter."
} else {
    if (Test-Path -LiteralPath $LockFile) {
        Write-GuardLog WARN "stale lock file found; will overwrite. (Previous wrapper crashed?)"
    }
    foreach ($name in $AdapterName) {
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        if (Disable-KaringAdapter -Name $name) {
            $disabledAdapters.Add($name)
        }
    }
}

$proc = $null
try {
    # The in-app startup menu (aliases from configs.json) is watchdog's default in
    # TUI mode. Suppress it when this wrapper already made the choice for the user,
    # or when the caller asked for no menu at all - and then record that choice, since
    # the app only records what its own menu picked.
    $wdArgs = @("--config","`"$ConfigPath`"")
    if ($Language) {
        $wdArgs = @("--lang", $Language) + $wdArgs
    }
    if ($NoPicker -or $LegacyPicker) {
        $wdArgs += "--no-pick"
        Save-ConfigSelection -Path $ConfigPath
    }
    Write-GuardLog INFO "starting watchdog: $WatchdogExe $($wdArgs -join ' ')"
    $proc = Start-Process -FilePath $WatchdogExe -ArgumentList $wdArgs -PassThru -NoNewWindow -WorkingDirectory $ScriptDir

    if ($null -eq $proc) {
        throw "Start-Process returned null for $WatchdogExe"
    }

    if (-not $NoGuard) {
        Write-LockFile -WatchdogPid $proc.Id -WatchdogPath $WatchdogExe -AdapterNames $AdapterName
    }

    # No background verification here: in TUI mode watchdog.exe relaunches itself in
    # Windows Terminal and THIS process exits within seconds (karing-guard.log shows
    # "watchdog exited with code 0" 2-9 s after every start), so a job tied to it could
    # never observe the settling window. last.verified_at is therefore not written by the
    # wrapper; the startup choice does not depend on it (see Get-LastGoodConfig).
    $proc.WaitForExit()
    Write-GuardLog INFO "watchdog exited with code $($proc.ExitCode)."
} finally {
    # Defensive terminal-mode reset on exit. Bubble Tea normally restores
    # these on graceful shutdown, but if watchdog was force-killed
    # (Stop-Process -Force, TerminateProcess) its signal handler never
    # ran and modes are still enabled in this console. Disable
    # unconditionally — sequences are no-ops if the modes were already
    # off. Covers focus reporting (root cause of [I/[O leaks on alt-tab),
    # mouse tracking variants, bracketed paste, cursor, alt screen.
    try {
        [Console]::Write("`e[?1004l`e[?1003l`e[?1002l`e[?1000l`e[?1006l`e[?2004l`e[?25h`e[?1049l")
    } catch {}

    foreach ($name in $disabledAdapters) {
        Enable-KaringAdapter -Name $name
    }
    Remove-LockFile

    # Universal WT tab auto-close (Tier 2 fix). When running inside Windows
    # Terminal, the tab otherwise lingers as a dead PowerShell prompt after
    # watchdog exits — purely a function of the user's per-profile
    # closeOnExit setting (default in some configs is "never"). Rather than
    # require every machine to be configured the same way, post WM_CLOSE
    # to our own console window so the tab closes regardless. No-op in
    # classic conhost or any other host that has no $env:WT_SESSION.
    #
    # Best-effort: PostMessage is async, never throws, and a failure here
    # must not mask the real watchdog exit code below. Catch-and-swallow
    # any reflection / type-load issue.
    if ($env:WT_SESSION) {
        try {
            Add-Type -MemberDefinition @'
[DllImport("user32.dll")]
public static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr wparam, IntPtr lparam);
'@ -Name SelfCloseHelper -Namespace VpnPilot -ErrorAction SilentlyContinue
            $hwnd = (Get-Process -Id $PID).MainWindowHandle
            if ($hwnd -ne [IntPtr]::Zero) {
                # WM_CLOSE = 0x0010 — tells the host window to close itself.
                [VpnPilot.SelfCloseHelper]::PostMessage($hwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
            }
        } catch {
            Write-GuardLog DEBUG "WT self-close failed (non-fatal): $($_.Exception.Message)"
        }
    }
}

if ($null -ne $proc) {
    exit $proc.ExitCode
}
exit 1
