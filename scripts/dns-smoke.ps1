#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only DNS/routing smoke check. Thin forwarder to the consolidated
    doctor: `scripts\doctor.ps1 -Area dns,routes`.

.DESCRIPTION
    The checks this script used to carry (internal-DNS hang, admin-bypass hosts
    leaving the TUN, the DoH note) now live in the doctor's `dns` and `routes`
    areas, where they share one topology discovery with the rest of the sweep.
    Two things improved in the move and are the reason not to keep a second
    copy here:

      * the DNS servers, the client each one rides, and the bypass addresses
        are read from the generated sing-box config instead of being restated
        as defaults here. This file's defaults had gone stale -- it still
        probed a corp resolver that config.yaml had recorded as dead since a
        switch to its successor, so a healthy stack reported a FAIL every run.
      * the UDP:53 canary runs first. sing-box answers port 53 for every
        destination on this box, so "server X answered" proves nothing on its
        own, and the old table presented those answers as PASS.

    The name is kept because BACKLOG B8 and PLAN.INTERNAL-CLIENT reference it
    as the baseline-then-diff step around a sing-box format migration. Exit
    code is still 0 when nothing failed.

.EXAMPLE
    .\scripts\dns-smoke.ps1
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Forward
)

$doctor = Join-Path $PSScriptRoot 'doctor.ps1'
if (-not (Test-Path -LiteralPath $doctor)) { throw "doctor.ps1 not found next to this script: $doctor" }

Write-Host 'dns-smoke is now scripts\doctor.ps1 -Area dns,routes' -ForegroundColor DarkGray

# Forwarded through a child powershell.exe on purpose. Splatting an array into
# a call passes every element POSITIONALLY, so "-Quick" would arrive as a value
# for the next positional parameter instead of setting the switch.
$argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $doctor, '-Area', 'dns,routes') + @($Forward)
& powershell.exe @argv
exit $LASTEXITCODE
