#Requires -Version 5.1
<#
.SYNOPSIS
    Egress chain diagnosis. Thin forwarder to the consolidated doctor:
    `scripts\doctor.ps1 -Area chain,policy,clients`.

.DESCRIPTION
    This script's hop-by-hop walk (fronts, sing-box, underlay, fail-closed
    selectors, -Fix, -Escape) became the chain/policy/clients areas of
    scripts\doctor.ps1, which discovers the same topology from the generated
    sing-box config and shares one verdict engine with the DNS, route, log and
    host checks. Keeping a second copy would mean two places to update when a
    port or a client moves, which is exactly how the old port contract went
    stale.

    Every switch this script accepted still works, because they are forwarded
    verbatim: -Fix, -Escape, -SharedPort, -BeaconPort, -PilotPort,
    -SingBoxPort, -ClashUrl, -Target, -WatchdogLog, -ProbeTimeoutMs.

.EXAMPLE
    .\scripts\egress-doctor.ps1 -Fix
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Forward
)

$doctor = Join-Path $PSScriptRoot 'doctor.ps1'
if (-not (Test-Path -LiteralPath $doctor)) { throw "doctor.ps1 not found next to this script: $doctor" }

Write-Host 'egress-doctor is now scripts\doctor.ps1 -Area chain,policy,clients' -ForegroundColor DarkGray

# Forwarded through a child powershell.exe on purpose. Splatting an array into
# a call passes every element POSITIONALLY, so "-Quick" would arrive as a value
# for the next positional parameter instead of setting the switch.
$argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $doctor, '-Area', 'chain,policy,clients') + @($Forward)
& powershell.exe @argv
exit $LASTEXITCODE
