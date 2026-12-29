# B151: content allowlist complement. Dot-source from release.ps1 or tests.
# Denylist: UTF-8 literal tokens, one per line; blank lines and # comments ignored.
# Never print a token, a matched line, or binary content.
function Read-ReleaseDenylist {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw 'Release content check requires an external denylist file (-DenylistPath or VPN_PILOT_RELEASE_DENYLIST).'
    }
    $lineNumber = 0
    $entries = @(foreach ($line in [IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8)) {
        $lineNumber++
        $token = $line.Trim()
        if (-not $token -or $token.StartsWith('#')) { continue }
        # Case-sensitive, whole token: a lower-case "newa" must not match the Unicode
        # script name "Newa" that Go's unicode tables embed in every binary.
        $pattern = '(?<![\p{L}\p{N}_])' + [regex]::Escape($token) + '(?![\p{L}\p{N}_])'
        [pscustomobject]@{
            Line = $lineNumber
            Matcher = [regex]::new($pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant, [timespan]::FromSeconds(10))
        }
    })
    if ($entries.Count -eq 0) { throw 'Release content denylist contains no tokens.' }
    return $entries
}

# The README needs this address for `git clone`, and it names the account that a denylist may
# hold. Only this exact address is allowed: any other use of the same token still fails.
$ReleasePublicAddress = 'https://github.com/chasnoyt/vpn-pilot'
function Test-ReleaseToken {
    param([regex]$Matcher, [string]$Text)
    if (-not $Matcher.IsMatch($Text)) { return $false }
    $address = [regex]::Escape($ReleasePublicAddress) + '(?![\w-])'
    return $Matcher.IsMatch([regex]::Replace($Text, $address, ' '))
}

function Assert-ReleaseContent {
    param([string]$Root, [string]$DenylistPath)
    $entries = @(Read-ReleaseDenylist $DenylistPath)
    $base = (Resolve-Path -LiteralPath $Root -ErrorAction Stop).Path.TrimEnd('\', '/')
    $hits = 0
    foreach ($file in (Get-ChildItem -LiteralPath $base -File -Recurse -Force -ErrorAction Stop)) {
        $relative = $file.FullName.Substring($base.Length + 1)
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        # Go strings are UTF-8; Windows resources can contain UTF-16 in either
        # byte order. Both alignments cover strings embedded in arbitrary bytes.
        $texts = @([Text.Encoding]::UTF8.GetString($bytes))
        foreach ($encoding in @([Text.Encoding]::Unicode, [Text.Encoding]::BigEndianUnicode)) {
            $texts += $encoding.GetString($bytes)
            if ($bytes.Length -gt 1) { $texts += $encoding.GetString($bytes, 1, $bytes.Length - 1) }
        }
        foreach ($entry in $entries) {
            try {
                $matched = $entry.Matcher.IsMatch($relative)
                foreach ($text in $texts) {
                    if ($matched) { break }
                    $matched = Test-ReleaseToken $entry.Matcher $text
                }
            } catch {
                # Regex exceptions can include their pattern: redact the exception.
                throw "Release content scan failed: file=$relative denylist-line=$($entry.Line)"
            }
            if ($matched) {
                Write-Output "Release content match: file=$relative denylist-line=$($entry.Line)"
                $hits++
            }
        }
    }
    if ($hits -gt 0) { throw "Release content check failed ($hits file/token matches); archive not approved." }
}
