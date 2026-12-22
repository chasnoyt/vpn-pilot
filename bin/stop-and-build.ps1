# Elevated chain: stop watchdog gracefully, then rebuild.
# Output is teed to .build/stop-and-build.log so the non-elevated caller can read the result.

$ErrorActionPreference = 'Continue'
$repoRoot = Split-Path -Parent $PSScriptRoot
$logPath = Join-Path $repoRoot '.build\stop-and-build.log'
Remove-Item $logPath -ErrorAction SilentlyContinue
function Tee-Log {
    param([string]$Line)
    Write-Host $Line
    Add-Content -LiteralPath $logPath -Value $Line -Encoding UTF8
}

Tee-Log "[chain] started $((Get-Date).ToString('o')) -- caller IL=High (elevated)"
Set-Location -LiteralPath $repoRoot

Tee-Log "[chain] === STEP 1: stop-watchdog.ps1 ==="
$stopOut = & .\scripts\stop-watchdog.ps1 -TimeoutSeconds 10 *>&1 | Out-String
$stopOut.Split("`n") | ForEach-Object { Tee-Log "  $_" }
Tee-Log "[chain] stop exit=$LASTEXITCODE"

Start-Sleep -Milliseconds 500

# Confirm watchdog actually died before we try to overwrite bin/watchdog.exe.
$alive = Get-Process watchdog -ErrorAction SilentlyContinue
if ($alive) {
    Tee-Log "[chain] ABORT -- watchdog still alive after stop: PIDs=$(($alive.Id) -join ',')"
    exit 2
}
Tee-Log "[chain] watchdog confirmed dead -- bin/watchdog.exe is now writable"

Tee-Log "[chain] === STEP 2: build.ps1 ==="
$buildOut = & .\scripts\build.ps1 *>&1 | Out-String
$buildOut.Split("`n") | ForEach-Object { Tee-Log "  $_" }
Tee-Log "[chain] build exit=$LASTEXITCODE"

Tee-Log "[chain] === STEP 3: verify ==="
$sig = Get-AuthenticodeSignature .\bin\watchdog.exe
Tee-Log "  signature: $($sig.Status)"
$info = Get-Item .\bin\watchdog.exe
Tee-Log "  binary: size=$($info.Length) written=$($info.LastWriteTime.ToString('o'))"
if (Test-Path .\.build\state.json) {
    $state = Get-Content .\.build\state.json -Raw | ConvertFrom-Json
    Tee-Log "  build number: $($state.counters.watchdog_build)"
}

Tee-Log "[chain] done"
