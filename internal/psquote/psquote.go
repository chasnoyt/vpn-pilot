// Package psquote provides safe quoting for values embedded in PowerShell
// single-quoted string literals. PS treats single-quoted strings as raw —
// no backtick escapes, no $-expansion, no \-escapes. The only sequence that
// breaks the literal is a single quote, which PowerShell escapes by doubling:
// `'Bob''s TUN'` parses as `Bob's TUN`.
//
// Six packages previously carried identical four-line copies of this helper
// (escapePS / escapePSSingleQuoted) — wintunguard, dnscleanup, nrptguard,
// tunnelhealth, orchestrator/tun_cleanup, control/adapters. They are now
// thin call-through users of psquote.Escape. Keep it that way: any new PS
// shell-out site must call psquote.Escape, not re-introduce a local copy.
//
// Scope: ONLY single-quoted PS literals. Do not use for double-quoted
// strings (they need backtick escaping for $ and ") or for cmdlet parameter
// names. For path-like values that may contain `'` characters, wrap as:
//
//	command := "Get-NetAdapter -Name '" + psquote.Escape(alias) + "'"
package psquote

import "strings"

// Escape doubles every single-quote character so the resulting string is
// safe to embed inside a PowerShell single-quoted literal. The caller is
// responsible for adding the surrounding quotes.
func Escape(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
