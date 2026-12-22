[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # Exact .ovpn file to convert. If omitted, the script searches common OpenVPN locations.
    [string] $Source,

    # Wildcard filter for file name, base name, or full path, for example "*corp*".
    [string] $Name,

    # Destination directory. Defaults to the source .ovpn directory so OpenVPN GUI can see the copy.
    [string] $OutputDir,

    # Additional or replacement roots to search recursively for .ovpn files.
    [string[]] $SearchRoot,

    # Convert every matched source. Without this, multiple matches are treated as ambiguous.
    [switch] $All,

    # Overwrite an existing *-vpnpilot.ovpn file.
    [switch] $Force,

    # Only print discovered candidates.
    [switch] $ListOnly,

    # Do not add disable-dco. By default TAP is preferred for stable VPN Pilot adapter watching.
    [switch] $KeepDco,

    # Ensure server-poll-timeout is at least this value. Set 0 to leave it unchanged.
    [int] $MinServerPollTimeout = 20
)

$ErrorActionPreference = "Stop"

function Add-UniquePath {
    param(
        $List,
        [string] $Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return
    }

    if (-not ($List -contains $Path)) {
        [void] $List.Add($Path)
    }
}

function Join-IfRoot {
    param(
        [string] $Root,
        [string] $Child
    )

    if ([string]::IsNullOrWhiteSpace($Root)) {
        return $null
    }
    return (Join-Path $Root $Child)
}

function Get-FullPathNoRequire {
    param([Parameter(Mandatory = $true)][string] $Path)

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath $Path))
}

function Get-DefaultSearchRoots {
    $roots = New-Object 'System.Collections.Generic.List[string]'

    Add-UniquePath -List $roots -Path (Join-IfRoot $env:USERPROFILE "OpenVPN\config")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:USERPROFILE "OpenVPN\config-auto")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:APPDATA "OpenVPN Connect\profiles")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:LOCALAPPDATA "OpenVPN Connect\profiles")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:ProgramData "OpenVPN\config")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:ProgramData "OpenVPN\config-auto")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:ProgramData "OpenVPN Connect\profiles")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:ProgramFiles "OpenVPN\config")
    Add-UniquePath -List $roots -Path (Join-IfRoot $env:ProgramFiles "OpenVPN\config-auto")
    Add-UniquePath -List $roots -Path (Join-IfRoot ${env:ProgramFiles(x86)} "OpenVPN\config")
    Add-UniquePath -List $roots -Path (Join-IfRoot ${env:ProgramFiles(x86)} "OpenVPN\config-auto")

    $usersRoot = Split-Path -Parent $env:USERPROFILE
    if (-not [string]::IsNullOrWhiteSpace($usersRoot)) {
        try {
            if (Test-Path -LiteralPath $usersRoot -PathType Container -ErrorAction Stop) {
                Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    Add-UniquePath -List $roots -Path (Join-Path $_.FullName "OpenVPN\config")
                    Add-UniquePath -List $roots -Path (Join-Path $_.FullName "OpenVPN\config-auto")
                }
            }
        } catch {
            Write-Warning "Skipping user profile scan under '$usersRoot': $($_.Exception.Message)"
        }
    }

    return $roots.ToArray()
}

function Resolve-SearchRoots {
    param([string[]] $Roots)

    $resolved = New-Object 'System.Collections.Generic.List[string]'
    foreach ($root in $Roots) {
        if ([string]::IsNullOrWhiteSpace($root)) {
            continue
        }
        try {
            if (-not (Test-Path -LiteralPath $root -PathType Container -ErrorAction Stop)) {
                continue
            }
            $full = (Resolve-Path -LiteralPath $root -ErrorAction Stop).ProviderPath
            Add-UniquePath -List $resolved -Path $full
        } catch {
            Write-Warning "Skipping search root '$root': $($_.Exception.Message)"
        }
    }
    return $resolved.ToArray()
}

function Get-OvpnCandidates {
    param([string[]] $Roots)

    $seen = @{}
    $out = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    foreach ($root in $Roots) {
        Get-ChildItem -LiteralPath $root -Filter "*.ovpn" -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.BaseName -match '(?i)-vpnpilot$') {
                return
            }
            $key = $_.FullName.ToLowerInvariant()
            if ($seen.ContainsKey($key)) {
                return
            }
            $seen[$key] = $true
            [void] $out.Add($_)
        }
    }
    return @($out | Sort-Object FullName)
}

function Test-ActiveDirective {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Line,
        [Parameter(Mandatory = $true)]
        [string] $Name
    )

    $trim = $Line.Trim()
    if ($trim.Length -eq 0 -or $trim.StartsWith("#") -or $trim.StartsWith(";")) {
        return $false
    }

    return $trim -match ("(?i)^" + [regex]::Escape($Name) + "(\s+|$)")
}

function Test-OpenVPNDefaultRoute {
    param([string] $Line)

    $trim = ($Line -replace '\s+#.*$', '').Trim()
    if ($trim.Length -eq 0 -or $trim.StartsWith("#") -or $trim.StartsWith(";")) {
        return $false
    }

    $parts = $trim -split '\s+'
    if ($parts.Count -lt 2) {
        return $false
    }

    if ($parts[0] -ieq "route") {
        if ($parts.Count -lt 3) {
            return $false
        }
        $prefix = $parts[1]
        $mask = $parts[2]
        return (
            ($prefix -eq "0.0.0.0" -and $mask -eq "0.0.0.0") -or
            ($prefix -eq "0.0.0.0" -and $mask -eq "128.0.0.0") -or
            ($prefix -eq "128.0.0.0" -and $mask -eq "128.0.0.0")
        )
    }

    if ($parts[0] -ieq "route-ipv6") {
        return ($parts[1] -in @("::/0", "::/1", "8000::/1"))
    }

    return $false
}

function Get-InlineInsertIndex {
    param([System.Collections.Generic.List[string]] $Lines)

    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i].TrimStart().StartsWith("<")) {
            return $i
        }
    }
    return $Lines.Count
}

function ConvertTo-VpnPilotOpenVPNProfile {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $Lines,
        [switch] $KeepDco,
        [int] $MinServerPollTimeout
    )

    $out = New-Object 'System.Collections.Generic.List[string]'
    $changes = New-Object 'System.Collections.Generic.List[string]'

    $hasRouteNoPull = $false
    $hasPullFilterRedirectGateway = $false
    $hasDisableDco = $false
    $hasServerPollTimeout = $false
    $hasVpnPilotMarker = $false

    foreach ($line in $Lines) {
        $trim = $line.Trim()
        if ($trim -match '(?i)vpnpilot') {
            $hasVpnPilotMarker = $true
        }
        if (Test-ActiveDirective $line "route-nopull") {
            $hasRouteNoPull = $true
        }
        if (Test-ActiveDirective $line "disable-dco") {
            $hasDisableDco = $true
        }
        if ((Test-ActiveDirective $line "pull-filter") -and $trim -match '(?i)\bignore\b' -and $trim -match '(?i)redirect-gateway') {
            $hasPullFilterRedirectGateway = $true
        }

        if (Test-ActiveDirective $line "redirect-gateway") {
            [void] $out.Add("; vpnpilot disabled: $line")
            [void] $changes.Add("commented redirect-gateway")
            continue
        }

        if (Test-OpenVPNDefaultRoute $line) {
            [void] $out.Add("; vpnpilot disabled: $line")
            [void] $changes.Add("commented explicit default/split-default route")
            continue
        }

        if (Test-ActiveDirective $line "block-outside-dns") {
            [void] $out.Add("; vpnpilot disabled: $line")
            [void] $changes.Add("commented block-outside-dns")
            continue
        }

        if (Test-ActiveDirective $line "server-poll-timeout") {
            $hasServerPollTimeout = $true
            if ($MinServerPollTimeout -gt 0 -and $trim -match '(?i)^server-poll-timeout\s+(\d+)\s*$') {
                $current = [int] $Matches[1]
                if ($current -lt $MinServerPollTimeout) {
                    [void] $out.Add("server-poll-timeout $MinServerPollTimeout")
                    [void] $changes.Add("raised server-poll-timeout to $MinServerPollTimeout")
                    continue
                }
            }
        }

        [void] $out.Add($line)
    }

    $toInsert = New-Object 'System.Collections.Generic.List[string]'
    if (-not $hasVpnPilotMarker) {
        [void] $toInsert.Add("")
        [void] $toInsert.Add("# vpnpilot: OpenVPN is an underlay; sing-box owns default route and DNS.")
    }
    if (-not $KeepDco -and -not $hasDisableDco) {
        [void] $toInsert.Add("disable-dco")
        [void] $changes.Add("added disable-dco")
    }
    if (-not $hasRouteNoPull) {
        [void] $toInsert.Add("route-nopull")
        [void] $changes.Add("added route-nopull")
    }
    if (-not $hasPullFilterRedirectGateway) {
        [void] $toInsert.Add("pull-filter ignore redirect-gateway")
        [void] $changes.Add("added pull-filter ignore redirect-gateway")
    }
    if ($MinServerPollTimeout -gt 0 -and -not $hasServerPollTimeout) {
        [void] $toInsert.Add("server-poll-timeout $MinServerPollTimeout")
        [void] $changes.Add("added server-poll-timeout $MinServerPollTimeout")
    }

    if ($toInsert.Count -gt 0) {
        $insertAt = Get-InlineInsertIndex $out
        $out.InsertRange($insertAt, $toInsert.ToArray())
    }

    return [pscustomobject]@{
        Lines = $out.ToArray()
        Changes = [string[]] ($changes | Select-Object -Unique)
    }
}

function Resolve-SourceFiles {
    if (-not [string]::IsNullOrWhiteSpace($Source)) {
        if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
            throw "Source .ovpn file not found: $Source"
        }
        $item = Get-Item -LiteralPath $Source
        if ($item.Extension -ine ".ovpn") {
            throw "Source must be an .ovpn file: $($item.FullName)"
        }
        return @($item)
    }

    $roots = if ($SearchRoot -and $SearchRoot.Count -gt 0) { $SearchRoot } else { Get-DefaultSearchRoots }
    $resolvedRoots = Resolve-SearchRoots $roots
    $candidates = @(Get-OvpnCandidates $resolvedRoots)

    if (-not [string]::IsNullOrWhiteSpace($Name)) {
        $candidates = @($candidates | Where-Object {
            $_.Name -like $Name -or $_.BaseName -like $Name -or $_.FullName -like $Name
        })
    }

    if ($ListOnly) {
        if ($candidates.Count -eq 0) {
            Write-Host "No .ovpn candidates found."
            return @()
        }
        Write-Host "OpenVPN .ovpn candidates:"
        foreach ($candidate in $candidates) {
            Write-Host ("- {0}" -f $candidate.FullName)
        }
        return @()
    }

    if ($candidates.Count -eq 0) {
        throw "No .ovpn file found. Pass -Source <path> or -SearchRoot <dir>."
    }

    if ($candidates.Count -gt 1 -and -not $All) {
        Write-Host "Multiple .ovpn candidates found. Re-run with -Name, -Source, or -All:"
        foreach ($candidate in $candidates) {
            Write-Host ("- {0}" -f $candidate.FullName)
        }
        throw "Ambiguous OpenVPN profile selection."
    }

    return @($candidates)
}

function Get-DestinationPath {
    param(
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo] $SourceFile
    )

    if ($SourceFile.BaseName -match '(?i)-vpnpilot$') {
        throw "Refusing to use an existing VPN Pilot copy as a source: $($SourceFile.FullName)"
    }

    $destDir = if ([string]::IsNullOrWhiteSpace($OutputDir)) {
        $SourceFile.DirectoryName
    } else {
        $OutputDir
    }

    return Join-Path $destDir ("{0}-vpnpilot.ovpn" -f $SourceFile.BaseName)
}

$sources = @(Resolve-SourceFiles)
if ($sources.Count -eq 0) {
    return
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
foreach ($sourceFile in $sources) {
    $dest = Get-DestinationPath $sourceFile
    if ((Test-Path -LiteralPath $dest -PathType Leaf) -and -not $Force) {
        throw "Destination already exists: $dest. Re-run with -Force to overwrite."
    }

    $resolvedSource = (Resolve-Path -LiteralPath $sourceFile.FullName).ProviderPath
    $resolvedDestDir = Get-FullPathNoRequire (Split-Path -Parent $dest)
    $resolvedDest = Join-Path $resolvedDestDir (Split-Path -Leaf $dest)

    if ($PSCmdlet.ShouldProcess($resolvedDest, "Create VPN Pilot OpenVPN profile copy from $resolvedSource")) {
        if (-not (Test-Path -LiteralPath $resolvedDestDir -PathType Container)) {
            New-Item -ItemType Directory -Force -Path $resolvedDestDir | Out-Null
        }
        $rawLines = [System.IO.File]::ReadAllLines($resolvedSource)
        $converted = ConvertTo-VpnPilotOpenVPNProfile -Lines $rawLines -KeepDco:$KeepDco -MinServerPollTimeout $MinServerPollTimeout
        [System.IO.File]::WriteAllLines($resolvedDest, $converted.Lines, $utf8NoBom)

        Write-Host "Created: $resolvedDest"
        Write-Host "Source : $resolvedSource"
        if ($converted.Changes.Count -gt 0) {
            Write-Host "Changes:"
            foreach ($change in $converted.Changes) {
                Write-Host ("- {0}" -f $change)
            }
        } else {
            Write-Host "Changes: none; source already had VPN Pilot-safe directives."
        }
    }
}
