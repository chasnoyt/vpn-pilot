package activator

import (
	"regexp"
	"strconv"
	"strings"
)

// FastFailCategory tags the *kind* of fatal error observed when a child process
// (sing-box) exits inside FastFailWindow. The state machine treats every
// fast-fail identically — hold in StateConfigError, wait for manual restart —
// but the UI uses this tag to render a more specific attention text and to
// suggest the right fix.
//
// The semantics are intentionally narrow: only patterns we can match with high
// confidence are tagged. Everything else stays FastFailUnknown so the UI falls
// back to the existing "open Advanced Config Wizard [w] to fix config.yaml"
// hint without invented specificity.
type FastFailCategory string

const (
	// FastFailUnknown means the FATAL tail did not match any known signature.
	// UI falls back to the legacy "fix config.yaml" rendering.
	FastFailUnknown FastFailCategory = ""

	// FastFailBindConflict means a `listen`/`bind` syscall failed because
	// another process holds the address:port. Detail carries Port (and Host
	// when extractable).
	FastFailBindConflict FastFailCategory = "bind-conflict"

	// FastFailPermission means the child reported access denied / EACCES,
	// typically pointing at admin-only resources (low ports, registry, WFP,
	// SeLoadDriver). Suggests "restart as admin (UAC)".
	FastFailPermission FastFailCategory = "permission-denied"

	// FastFailMissingDep means a referenced resource is absent on disk:
	// config path, sing-box.exe, or named interface/adapter. Detail.Resource
	// carries the missing identifier when extractable.
	FastFailMissingDep FastFailCategory = "missing-dep"

	// FastFailConfigParse means the config text failed schema validation /
	// YAML/JSON unmarshal — a *real* "fix config.yaml" situation.
	FastFailConfigParse FastFailCategory = "config-parse"
)

// FastFailDetail is the bag of extracted facts that accompany a category.
// Each field is optional and zero-valued unless the matched regex was able to
// pull it out of the FATAL tail.
type FastFailDetail struct {
	Port     int    // BindConflict
	Host     string // BindConflict, e.g. "127.0.0.1"
	Resource string // MissingDep / Permission — file path, adapter name, etc.
}

// ToStringMap projects a FastFailDetail onto a plain string map so it can ride
// on events.Event without an import cycle. Empty fields are omitted; the call
// returns nil for an all-empty detail.
func (d FastFailDetail) ToStringMap() map[string]string {
	out := map[string]string{}
	if d.Port != 0 {
		out["port"] = strconv.Itoa(d.Port)
	}
	if d.Host != "" {
		out["host"] = d.Host
	}
	if d.Resource != "" {
		out["resource"] = d.Resource
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// classifier is a tagged regex: the first match wins. Order matters — put
// more specific patterns first.
type classifier struct {
	cat FastFailCategory
	re  *regexp.Regexp
	// extract pulls the FastFailDetail out of the regex's named or numbered
	// capture groups. Nil means "category-only, no detail".
	extract func(re *regexp.Regexp, match []string) FastFailDetail
}

// fastFailClassifiers is populated by an init function below so the regex
// values can be captured into the extract closures without depending on
// slice indices.
var fastFailClassifiers []classifier

func init() {
	// --- BindConflict ----------------------------------------------------
	// sing-box on Windows wraps Go net.Listen errors:
	//   FATAL[0002] start service: start inbound/http[http-bridge]: \
	//     listen tcp 127.0.0.1:18080: bind: Only one usage of each socket \
	//     address (protocol/network address/port) is normally permitted.
	// Linux variant: "bind: address already in use".
	bindWithAddr := regexp.MustCompile(
		`listen\s+(?:tcp|udp)\s+(?P<host>[0-9a-fA-F:.\[\]]+):(?P<port>\d+):\s*bind:` +
			`\s*(?:Only one usage of each socket address|address already in use)`,
	)
	bindGeneric := regexp.MustCompile(
		`bind:\s*(?:Only one usage of each socket address|address already in use)`,
	)

	// --- Permission ------------------------------------------------------
	// Generic EACCES wrappers from Go std + Windows ERROR_ACCESS_DENIED (5)
	// rendered as either English or localized ("Отказано в доступе").
	permission := regexp.MustCompile(
		`(?i)(?:permission denied|access is denied|operation not permitted|Отказано в доступе)`,
	)

	// --- MissingDep ------------------------------------------------------
	// "no such file/directory" / Windows "cannot find the (file|path)
	// specified" / "open <path>: ..."
	missingFile := regexp.MustCompile(
		`(?i)(?:open\s+(?P<path>[^\s:]+):\s*(?:The system cannot find|no such file)|` +
			`no such file or directory|cannot find the (?:file|path) specified)`,
	)
	// Missing interface/adapter ("no such interface", "interface X not
	// found", "adapter X not visible") — sing-box / wintunguard wording.
	missingIface := regexp.MustCompile(
		`(?i)(?:no such interface(?:\s+"?(?P<iface>[^"]+)"?)?|` +
			`interface\s+"?(?P<iface2>[^"]+)"?\s+not\s+(?:found|present)|` +
			`adapter\s+"?(?P<iface3>[^"]+)"?\s+not\s+(?:found|present|visible))`,
	)

	// --- ConfigParse -----------------------------------------------------
	// YAML/JSON decode + sing-box schema validation phrasing.
	parse := regexp.MustCompile(
		`(?i)(?:cannot unmarshal|json:\s*cannot unmarshal|yaml:\s*line\s+\d+|` +
			`unknown field|invalid (?:format|type|value)|decode config|parse config|` +
			`validate(?:\s+config)?:|missing required field|expected\s+\w+\s+but got)`,
	)

	fastFailClassifiers = []classifier{
		{
			cat: FastFailBindConflict,
			re:  bindWithAddr,
			extract: func(re *regexp.Regexp, m []string) FastFailDetail {
				d := FastFailDetail{Host: stripBrackets(pickNamed(re, m, "host"))}
				if p, err := strconv.Atoi(pickNamed(re, m, "port")); err == nil {
					d.Port = p
				}
				return d
			},
		},
		{
			cat: FastFailBindConflict,
			re:  bindGeneric,
		},
		{
			cat: FastFailPermission,
			re:  permission,
		},
		{
			cat: FastFailMissingDep,
			re:  missingFile,
			extract: func(re *regexp.Regexp, m []string) FastFailDetail {
				return FastFailDetail{Resource: pickNamed(re, m, "path")}
			},
		},
		{
			cat: FastFailMissingDep,
			re:  missingIface,
			extract: func(re *regexp.Regexp, m []string) FastFailDetail {
				for _, name := range []string{"iface", "iface2", "iface3"} {
					if v := pickNamed(re, m, name); v != "" {
						return FastFailDetail{Resource: v}
					}
				}
				return FastFailDetail{}
			},
		},
		{
			cat: FastFailConfigParse,
			re:  parse,
		},
	}
}

// ClassifyFastFail scans the trailing stderr from a fast-fail child and
// returns the matched category + extracted detail. The first matching
// classifier wins. Multi-line input is handled by checking each non-empty
// line; the first hit anywhere in the tail decides the category.
//
// Returns (FastFailUnknown, zero) when no classifier matches. The UI must
// treat this as the legacy "fix config.yaml" case.
func ClassifyFastFail(reason string) (FastFailCategory, FastFailDetail) {
	if strings.TrimSpace(reason) == "" {
		return FastFailUnknown, FastFailDetail{}
	}
	// Scan line-by-line: a FATAL tail can span several lines (sing-box
	// prefixes each with a colorized header). We pick the first line that
	// matches any classifier; this keeps "bind: ..." winning over a generic
	// "fix your config" wrapper that may appear later in the same tail.
	for _, line := range strings.Split(reason, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, c := range fastFailClassifiers {
			m := c.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			var d FastFailDetail
			if c.extract != nil {
				d = c.extract(c.re, m)
			}
			return c.cat, d
		}
	}
	return FastFailUnknown, FastFailDetail{}
}

// stripBrackets removes surrounding [] from IPv6 host tokens like "[::1]".
func stripBrackets(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return s
}

// pickNamed returns the value of named capture `name` from a regexp match,
// or "" if missing. Takes the regexp explicitly because the match slice
// alone doesn't carry the names.
func pickNamed(re *regexp.Regexp, match []string, name string) string {
	idx := re.SubexpIndex(name)
	if idx < 0 || idx >= len(match) {
		return ""
	}
	return strings.TrimSpace(match[idx])
}
