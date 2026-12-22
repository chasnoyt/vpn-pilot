# Derived-config markers: the contract between generator scripts and the pilot itself.
# Dot-source: . (Join-Path $PSScriptRoot 'lib\pilot-markers.ps1'). ASCII only (PS 5.1).
#
# A generator that builds one config from another stamps its output with comment lines;
# bin\start.ps1 and the in-app startup menu (cmd/watchdog/run.go) read them and know no
# generator by name:
#   # pilot-derived-from: config.yaml               source, relative to the derived file
#   # pilot-rebuild: scripts\<gen>.ps1 -Opt value    how to rebuild it; the reader adds
#                                                    -Path <source> -OutPath <derived>
#   # pilot-probe: host:port host:port              exits worth a TCP probe at start
# Option values in pilot-rebuild must not contain spaces; paths come from -Path/-OutPath.

$script:PilotStampNames = @('pilot-derived-from', 'pilot-rebuild')

# Returns the value of the first "# <Name>: value" line of Text, or ''.
function Get-PilotMarker {
    param([string] $Text, [string] $Name)
    $m = [regex]::Match($Text, '(?m)^[ \t]*#[ \t]*' + [regex]::Escape($Name) + ':[ \t]*(\S[^\r\n]*?)[ \t]*\r?$')
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}

# Rewrites the derived-from / rebuild stamp at the top of Text (any earlier stamp lines,
# wherever they are, are dropped first, so a copied or re-run file carries exactly one).
# From is made relative to the derived file's directory when it lives under it.
function Set-PilotDerivedStamp {
    param(
        [string] $Text,
        [string] $From,
        [string] $OutPath,
        [string] $Rebuild,
        [string] $Eol = "`n"
    )
    foreach ($n in $script:PilotStampNames) {
        $Text = [regex]::Replace($Text, '(?m)^[ \t]*#[ \t]*' + [regex]::Escape($n) + ':[^\r\n]*(\r?\n)?', '')
    }
    $outDir = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutPath))
    $src = [IO.Path]::GetFullPath($From)
    if ($src.StartsWith($outDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        $src = $src.Substring($outDir.TrimEnd('\').Length + 1)
    }
    $head = "# pilot-derived-from: $src$Eol"
    if ($Rebuild) { $head += "# pilot-rebuild: $Rebuild$Eol" }
    return $head + $Text
}

# pilot-rebuild belongs only to a generator whose output is complete. One whose output later
# scripts edit in place (a chain of local config generators) must not
# write it - a one-step rebuild would silently drop those edits.
