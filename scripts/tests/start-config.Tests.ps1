# Regression checks for the launcher's unattended config selection (bin/start.ps1).
# Only pure helpers are lifted from the launcher AST: no elevation, no adapter changes,
# no watchdog start. Runs under Windows PowerShell 5.1 and PowerShell 7. ASCII only.
$ErrorActionPreference = 'Stop'
$launcher = Join-Path $PSScriptRoot '..\..\bin\start.ps1'
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($launcher, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Launcher does not parse' }
foreach ($name in @('Write-GuardLog', 'Test-VerifiedConfigStamp', 'Get-LastGoodConfig', 'Save-ConfigSelection',
        'Get-ConfigMarker', 'Get-DerivedConfigs', 'Test-ExitReachable', 'Get-RuleSetManifest', 'Get-GeoAgeDays',
        'Resolve-RepoScript', 'Select-StartupConfig')) {
    $node = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
    if (-not $node) { throw "Missing helper: $name" }
    . ([scriptblock]::Create($node.Extent.Text))
}

# --- verified stamp parser (still drives the "selected, not verified" log wording) ---------
foreach ($value in @($null, '', 'broken', '0001-01-01T00:00:00Z', [datetime]::MinValue)) {
    if (Test-VerifiedConfigStamp $value) { throw 'Invalid verified stamp accepted' }
}
foreach ($value in @('2026-09-29T00:00:00Z', [datetime]'2026-09-29T00:00:00Z')) {
    if (-not (Test-VerifiedConfigStamp $value)) { throw 'Valid verified stamp rejected' }
}
Write-Host 'PASS verified timestamps (strings and PS7 DateTime)'

# --- fixture: a registry the Go side could have written, three config files ---------------
$scratch = Join-Path $PSScriptRoot ('..\..\.build\startup-config-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
try {
    $ScriptDir = $scratch
    $LogFile = Join-Path $scratch 'guard.log'
    $HomeConfig = Join-Path $scratch 'config.yaml'
    $TravelConfig = Join-Path $scratch 'config.travel.yaml'
    $GeConfig = Join-Path $scratch 'config.travel-local.yaml'
    [IO.File]::WriteAllText($HomeConfig, '# fixture')
    # Derived configs are recognised by their stamp, not by file name (scripts\lib\pilot-markers.ps1).
    [IO.File]::WriteAllText($TravelConfig, "# fixture`n    # pilot-derived-from: config.yaml`n")
    [IO.File]::WriteAllText($GeConfig, "# pilot-derived-from: config.travel.yaml`r`n# pilot-rebuild: scripts\gen.ps1 -Country am`r`n")
    [IO.File]::WriteAllText((Join-Path $scratch 'config.other.yaml'), '# hand-made, no stamp')
    [IO.File]::WriteAllText((Join-Path $scratch 'config.example.yaml'), '# pilot-derived-from: config.yaml')
    $derived = @(Get-DerivedConfigs)
    if (($derived | ForEach-Object { $_.Label }) -join ',' -ne 'config.travel-local.yaml,config.travel.yaml') { throw "Derived configs misread: $(($derived | ForEach-Object { $_.Label }) -join ',')" }
    if ([IO.Path]::GetFullPath($derived[0].From) -ne [IO.Path]::GetFullPath($TravelConfig) -or $derived[0].Rebuild -ne 'scripts\gen.ps1 -Country am') { throw 'Derived stamp values misread' }
    Write-Host 'PASS derived configs found by stamp, example and hand-made ones skipped'

    $RepoRoot = $scratch
    New-Item -ItemType Directory -Force -Path (Join-Path $scratch 'scripts') | Out-Null
    [IO.File]::WriteAllText((Join-Path $scratch 'scripts\gen.ps1'), '# fixture')
    if (-not (Resolve-RepoScript 'scripts\gen.ps1')) { throw 'Repo script not resolved' }
    foreach ($bad in @('..\gen.ps1', 'scripts\..\..\gen.ps1', 'scripts\missing.ps1', 'config.yaml', 'C:\Windows\x.ps1', '')) {
        if (Resolve-RepoScript $bad) { throw "Script outside scripts\ accepted: '$bad'" }
    }
    Write-Host 'PASS only an existing .ps1 under scripts\ is runnable from a marker'
    $ConfigsFile = Join-Path $scratch 'registry.json'
    $LastCfgFile = Join-Path $scratch 'missing-legacy.json'
    $NoPicker = $true; $LegacyPicker = $false; $PickTimeoutSeconds = 1

    function Write-Registry([string]$LastPath) {
        # Hand-written JSON with the Go writer's date shapes, so ConvertTo-Json's own
        # date handling never enters the fixture.
        $j = '{' + "`n" +
            '  "version": 1,' + "`n" +
            '  "configs": [' + "`n" +
            '    {' + "`n" +
            '      "alias": "home",' + "`n" +
            '      "path": ' + (ConvertTo-Json $HomeConfig) + ',' + "`n" +
            '      "added_at": "2026-09-06T22:14:09.0906743+03:00"' + "`n" +
            '    },' + "`n" +
            '    {' + "`n" +
            '      "alias": "travel-local",' + "`n" +
            '      "path": ' + (ConvertTo-Json $GeConfig) + ',' + "`n" +
            '      "note": "fixture",' + "`n" +
            '      "added_at": "2026-09-15T17:50:00+04:00"' + "`n" +
            '    }' + "`n" +
            '  ],' + "`n" +
            '  "last": {' + "`n" +
            '    "path": ' + (ConvertTo-Json $LastPath) + ',' + "`n" +
            '    "selected_at": "2026-09-29T11:25:00.2389072+04:00",' + "`n" +
            '    "verified_at": "0001-01-01T00:00:00Z"' + "`n" +
            '  }' + "`n" +
            '}' + "`n"
        [IO.File]::WriteAllText($ConfigsFile, $j, [Text.UTF8Encoding]::new($false))
    }

    # --- 1. a zero verified stamp does not demote the last selection --------------------
    Write-Registry $GeConfig
    if ((Get-LastGoodConfig) -ne $GeConfig) { throw 'Unverified last selection not resumed' }
    if (-not (Select-String -LiteralPath $LogFile -Pattern 'selected, not verified' -Quiet)) { throw 'Trust level not logged' }
    if ((Select-StartupConfig -Fallback $HomeConfig) -ne $GeConfig) { throw 'No-prompt start did not resume the last selection' }
    Write-Host 'PASS unverified selection resumed'

    # --- 2. a silent exit is logged, never swapped for the home config ---------------
    function Test-ExitReachable { param([string]$Path, [int]$TimeoutMs = 2500) return $false }
    if ((Select-StartupConfig -Fallback $HomeConfig) -ne $GeConfig) { throw 'Dead exit swapped the profile' }
    if (-not (Select-String -LiteralPath $LogFile -Pattern 'no reachable exit right now; starting it anyway' -Quiet)) { throw 'Dead exit not logged' }
    Write-Host 'PASS dead exit keeps the selected config'

    # --- 3. only a missing file falls back ----------------------------------------------
    Remove-Item -LiteralPath $GeConfig
    if ((Get-LastGoodConfig) -ne '') { throw 'Missing config resumed' }
    if ((Select-StartupConfig -Fallback $HomeConfig) -ne $HomeConfig) { throw 'Missing config did not fall back' }
    [IO.File]::WriteAllText($GeConfig, '# fixture')
    Remove-Item -LiteralPath $ConfigsFile
    if ((Get-LastGoodConfig) -ne '') { throw 'Missing registry resumed something' }
    Write-Host 'PASS fallback only without a file'

    # --- 4. a --no-pick start records its config without touching the rest -------------
    Write-Registry $GeConfig
    $before = [IO.File]::ReadAllText($ConfigsFile)
    Save-ConfigSelection -Path $TravelConfig
    $after = [IO.File]::ReadAllText($ConfigsFile)
    $doc = $after | ConvertFrom-Json
    if ($doc.last.path -ne $TravelConfig) { throw 'Selection not recorded' }
    $selected = [datetimeoffset]::Parse([string]$doc.last.selected_at, [Globalization.CultureInfo]::InvariantCulture)
    if (([datetimeoffset]::Now - $selected).TotalMinutes -gt 5) { throw 'selected_at not fresh' }
    if ($after -notmatch '"verified_at": "0001-01-01T00:00:00Z"') { throw 'verified_at was invented' }
    if ($before.Substring(0, $before.IndexOf('"last"')) -ne $after.Substring(0, $after.IndexOf('"last"'))) { throw 'Registry entries rewritten' }
    if ($after -notmatch '"added_at": "2026-09-06T22:14:09\.0906743\+03:00"') { throw 'Go-written date mangled' }
    if ($doc.configs.Count -ne 2 -or $doc.configs[1].note -ne 'fixture') { throw 'Registry entries lost' }
    if ((Get-LastGoodConfig) -ne $TravelConfig) { throw 'Recorded selection not resumed' }
    Write-Host 'PASS --no-pick selection recorded, registry preserved'

    # --- 5. registry without "last", and no registry at all -----------------------------
    [IO.File]::WriteAllText($ConfigsFile, "{`n  `"version`": 1,`n  `"configs`": []`n}`n", [Text.UTF8Encoding]::new($false))
    Save-ConfigSelection -Path $GeConfig
    $doc = (Get-Content -LiteralPath $ConfigsFile -Raw) | ConvertFrom-Json
    if ($doc.last.path -ne $GeConfig -or $doc.version -ne 1) { throw 'last not appended' }
    Remove-Item -LiteralPath $ConfigsFile
    Save-ConfigSelection -Path $GeConfig
    $doc = (Get-Content -LiteralPath $ConfigsFile -Raw) | ConvertFrom-Json
    if ($doc.last.path -ne $GeConfig -or @($doc.configs).Count -ne 0) { throw 'registry not created' }
    Write-Host 'PASS registry created or extended'

    # --- 6. nothing to choose here, but the app's own menu picked another config --------
    [IO.File]::WriteAllText($TravelConfig, '# no stamp any more')
    $other = Join-Path $scratch 'config.other.yaml'
    Write-Registry $other
    if (@(Get-DerivedConfigs).Count -ne 0) { throw 'Unstamped configs still counted as derived' }
    if ((Select-StartupConfig -Fallback $HomeConfig) -ne $other) { throw 'Single-config start dropped the last selection' }
    Write-Host 'PASS last selection resumed with nothing to choose from here'
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
