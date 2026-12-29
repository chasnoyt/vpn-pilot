$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\release-content-check.ps1')
$scratch = Join-Path $PSScriptRoot ('..\..\.build\release-content-test-' + [guid]::NewGuid().ToString('N'))
try {
    $stage = Join-Path $scratch 'stage'
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $deny = Join-Path $scratch 'deny.txt'
    # Synthetic tokens only: "newa" is a lower-case prefix of the Unicode script name
    # "Newa" (present in Go's tables), so it exercises the case and boundary rules.
    [IO.File]::WriteAllText($deny, "# synthetic fixtures`nnewa`nprivate.example`n", [Text.UTF8Encoding]::new($false))
    $file = Join-Path $stage 'sample.bin'
    $cases = @(
        @{Name='Unicode false positive'; Text='Newa newari prefixnewa newaSuffix'; Encoding=[Text.Encoding]::UTF8; Fail=$false},
        @{Name='literal domain'; Text='https://private.example/path'; Encoding=[Text.Encoding]::UTF8; Fail=$true},
        @{Name='regex metacharacters literal'; Text='privateXexample'; Encoding=[Text.Encoding]::UTF8; Fail=$false},
        @{Name='UTF8 binary'; Text="`0newa`0"; Encoding=[Text.Encoding]::UTF8; Fail=$true},
        @{Name='UTF16 LE'; Text="`0private.example`0"; Encoding=[Text.Encoding]::Unicode; Fail=$true},
        @{Name='UTF16 BE'; Text="`0private.example`0"; Encoding=[Text.Encoding]::BigEndianUnicode; Fail=$true},
        @{Name='unaligned UTF16'; Text="`0private.example`0"; Encoding=[Text.Encoding]::Unicode; Fail=$true; Prefix=$true}
    )
    foreach ($case in $cases) {
        $bytes = $case.Encoding.GetBytes($case.Text)
        if ($case.Prefix) { $bytes = [byte[]](@(42) + $bytes) }
        [IO.File]::WriteAllBytes($file, $bytes)
        $failed = $false
        $messages = [Collections.Generic.List[string]]::new()
        try { Assert-ReleaseContent $stage $deny | ForEach-Object { $messages.Add([string]$_) } }
        catch { $failed = $true; $messages.Add($_.Exception.Message) }
        if ($failed -ne $case.Fail) { throw "Unexpected result: $($case.Name)" }
        if (($messages -join ' ') -cmatch 'private\.example|newa') { throw 'Denylist value leaked in output' }
        Write-Host "PASS $($case.Name)"
    }
    # The public repository address is the one place where its owner's name may appear.
    $owner = $ReleasePublicAddress.Split('/')[3]
    [IO.File]::WriteAllText($deny, "$owner`n", [Text.UTF8Encoding]::new($false))
    $cases = @(
        @{Name='public address'; Text="git clone $ReleasePublicAddress.git"; Fail=$false},
        @{Name='owner elsewhere'; Text="$ReleasePublicAddress by $owner"; Fail=$true},
        @{Name='longer repository name'; Text="$ReleasePublicAddress-private"; Fail=$true},
        @{Name='another repository'; Text="https://github.com/$owner/other"; Fail=$true}
    )
    foreach ($case in $cases) {
        [IO.File]::WriteAllText($file, $case.Text, [Text.UTF8Encoding]::new($false))
        $failed = $false
        try { $null = Assert-ReleaseContent $stage $deny } catch { $failed = $true }
        if ($failed -ne $case.Fail) { throw "Unexpected result: $($case.Name)" }
        Write-Host "PASS $($case.Name)"
    }
    foreach ($value in @('', (Join-Path $scratch 'missing.txt'))) {
        $failed = $false
        try { $null = Read-ReleaseDenylist $value } catch { $failed = $true }
        if (-not $failed) { throw 'Missing denylist accepted' }
    }
    [IO.File]::WriteAllText($deny, "# empty`n")
    $failed = $false
    try { $null = Read-ReleaseDenylist $deny } catch { $failed = $true }
    if (-not $failed) { throw 'Empty denylist accepted' }
    Write-Host 'PASS missing and empty denylist rejected'
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
