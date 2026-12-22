package discover

import (
	"sort"
	"strings"
	"time"

	"singbox-watchdog/internal/winproc"
)

// processEnvFn is the test seam for reading another process's environment block.
// Production wires winproc.ProcessEnv (PEB walk); tests substitute a closure.
var processEnvFn = winproc.ProcessEnv

// EnvClass groups a network env var by what it controls, so the UI can render a
// verdict per class instead of per name (a proxy target gets a Pilot-relation
// check; a bypass list does not).
type EnvClass string

const (
	// ClassProxy is a proxy target — a URL or host:port an app dials instead of
	// going direct. This is the class that can bypass sing-box.
	ClassProxy EnvClass = "proxy"
	// ClassBypass is a no-proxy / bypass list (hosts that skip the proxy).
	ClassBypass EnvClass = "bypass"
	// ClassCABundle is a path to a CA certificate bundle (TLS trust override).
	ClassCABundle EnvClass = "ca"
	// ClassEndpoint is a non-proxy service endpoint (e.g. DOCKER_HOST).
	ClassEndpoint EnvClass = "endpoint"
	// ClassOption is a free-form options string that may embed proxy directives
	// (e.g. JAVA_TOOL_OPTIONS with -Dhttp.proxyHost=).
	ClassOption EnvClass = "option"
)

// catalogVar is one network env var an app is known to read (or notably NOT
// read). ignored=true marks a var that this specific app ignores even when set
// — the JVM never reads HTTP_PROXY, so surfacing it as "ignored" prevents a
// false sense of coverage.
type catalogVar struct {
	name    string
	class   EnvClass
	ignored bool
	note    string
}

// appEntry is a catalog record for one executable: the network env vars it
// reads and a one-line quirk note surfaced when the app is present.
type appEntry struct {
	vars []catalogVar
	note string
}

// universalProxyVars are the env vars the large majority of CLI HTTP clients
// read (curl, git, go, pip, wget, ...). Windows env is case-insensitive, so a
// single case-insensitive lookup covers HTTP_PROXY / http_proxy alike.
var universalProxyVars = []catalogVar{
	{name: "HTTP_PROXY", class: ClassProxy},
	{name: "HTTPS_PROXY", class: ClassProxy},
	{name: "ALL_PROXY", class: ClassProxy},
	{name: "NO_PROXY", class: ClassBypass},
}

// appEnvCatalog maps canonical exe name (lowercase, no ".exe" — matching
// winproc.Snapshot's Name) to the network env vars worth surfacing for it. The
// catalog is intentionally curated, not exhaustive: it bounds the PEB scan to
// known network clients (privacy + AV-friendliness) and encodes per-app quirks.
//
// Sources: curl man page, Go net/http/httpproxy, GitLab "We need to talk about
// NO_PROXY", npm/pip/requests docs, JVM networking properties.
var appEnvCatalog = map[string]appEntry{
	"curl": {vars: withUniversal(
		catalogVar{name: "CURL_CA_BUNDLE", class: ClassCABundle},
	)},
	"git": {vars: universalProxyVars,
		note: "git also honours http.proxy from .gitconfig (not an env var)"},
	"wget": {vars: universalProxyVars},
	"go": {vars: withUniversal(),
		note: "GOPROXY is a module mirror, not an HTTP proxy — not shown here"},
	"python": {vars: withUniversal(
		catalogVar{name: "REQUESTS_CA_BUNDLE", class: ClassCABundle},
	)},
	"pip": {vars: withUniversal(
		catalogVar{name: "PIP_PROXY", class: ClassProxy},
		catalogVar{name: "REQUESTS_CA_BUNDLE", class: ClassCABundle},
	)},
	"node": {vars: withUniversal(
		catalogVar{name: "NODE_EXTRA_CA_CERTS", class: ClassCABundle},
		catalogVar{name: "GLOBAL_AGENT_HTTP_PROXY", class: ClassProxy},
	),
		note: "Node core ignores *_PROXY; only npm and opt-in libraries (global-agent) read them"},
	"npm": {vars: withUniversal(
		catalogVar{name: "npm_config_proxy", class: ClassProxy},
		catalogVar{name: "npm_config_https_proxy", class: ClassProxy},
		catalogVar{name: "npm_config_noproxy", class: ClassBypass},
	)},
	"java": {vars: javaVars(), note: "the JVM ignores *_PROXY; it reads -Dhttp.proxyHost from JAVA_TOOL_OPTIONS"},
	"javaw": {vars: javaVars(), note: "the JVM ignores *_PROXY; it reads -Dhttp.proxyHost from JAVA_TOOL_OPTIONS"},
	"dotnet": {vars: withUniversal(),
		note: ".NET Core 3.0+ reads *_PROXY; .NET Framework uses WinINET instead"},
	"docker": {vars: withUniversal(
		catalogVar{name: "DOCKER_HOST", class: ClassEndpoint},
	)},
	"wsl": {vars: withUniversal(
		catalogVar{name: "WSLENV", class: ClassEndpoint},
	)},
	"aws": {vars: withUniversal()},
	"kubectl": {vars: withUniversal()},
	"terraform": {vars: withUniversal()},
	"gh": {vars: withUniversal()},
}

// withUniversal prepends the universal proxy quartet to app-specific vars so
// each catalog entry lists its full relevant set without repeating the quartet.
func withUniversal(extra ...catalogVar) []catalogVar {
	out := make([]catalogVar, 0, len(universalProxyVars)+len(extra))
	out = append(out, universalProxyVars...)
	out = append(out, extra...)
	return out
}

// javaVars is the JVM's set: the universal *_PROXY marked ignored (the JVM does
// not read them) plus the option strings it actually parses.
func javaVars() []catalogVar {
	out := []catalogVar{
		{name: "HTTP_PROXY", class: ClassProxy, ignored: true, note: "JVM ignores HTTP_PROXY"},
		{name: "HTTPS_PROXY", class: ClassProxy, ignored: true, note: "JVM ignores HTTPS_PROXY"},
		{name: "JAVA_TOOL_OPTIONS", class: ClassOption},
		{name: "_JAVA_OPTIONS", class: ClassOption},
	}
	return out
}

// AppEnvVar is one network env var read out of one live process. Value is
// redacted (URL userinfo and inline passwords stripped) before it leaves this
// package. Pilot-relation and staleness are NOT decided here — that is policy
// the UI layer computes against the active profile and the registry env scope.
type AppEnvVar struct {
	PID     uint32
	Process string
	Name    string
	Value   string
	Class   EnvClass
	Ignored bool
	Note    string
}

// AppEnvInfo is a snapshot of network env vars across the catalog-matched
// processes. Best-effort: Scanned counts matched processes, NoAccess counts
// those whose PEB could not be read (protected / raced exit). Notes collects
// the per-app quirk lines for the apps actually present.
type AppEnvInfo struct {
	Vars     []AppEnvVar
	Notes    []string
	Scanned  int
	NoAccess int
	At       time.Time
	Errors   []string
}

// HasAny reports whether any catalog-matched process had a network env var set.
func (a AppEnvInfo) HasAny() bool { return len(a.Vars) > 0 }

// AppEnv scans running processes whose name is in the catalog and returns their
// network env vars via a PEB read. Bounded and privacy-preserving: only
// catalog-known network clients are read, and only whitelisted vars leave the
// package. Non-Windows / unreadable processes contribute to NoAccess, never an
// error.
func AppEnv() AppEnvInfo {
	info := AppEnvInfo{At: time.Now()}
	snap, err := processSnapshotFn()
	if err != nil {
		info.Errors = append(info.Errors, "process snapshot: "+err.Error())
		return info
	}
	seenNote := map[string]bool{}
	for _, ps := range snap {
		entry, ok := appEnvCatalog[ps.Name]
		if !ok {
			continue
		}
		info.Scanned++
		env, err := processEnvFn(ps.PID)
		if err != nil {
			info.NoAccess++
			continue
		}
		vars := extractAppEnv(ps.PID, ps.Name, entry, env)
		if len(vars) > 0 && entry.note != "" && !seenNote[entry.note] {
			seenNote[entry.note] = true
			info.Notes = append(info.Notes, entry.note)
		}
		info.Vars = append(info.Vars, vars...)
	}
	sortAppEnvVars(info.Vars)
	sort.Strings(info.Notes)
	return info
}

// extractAppEnv resolves an app's catalog vars against a process's env map
// (case-insensitive, since Windows env names are case-insensitive) and returns
// the ones that are set, redacted. Pure — no syscalls — so it is fully testable
// without a Windows process.
func extractAppEnv(pid uint32, name string, entry appEntry, env map[string]string) []AppEnvVar {
	if len(env) == 0 {
		return nil
	}
	lower := make(map[string]string, len(env))
	for k, v := range env {
		lower[strings.ToLower(k)] = v
	}
	var out []AppEnvVar
	seen := map[string]bool{}
	for _, cv := range entry.vars {
		key := strings.ToLower(cv.name)
		if seen[key] {
			continue
		}
		val, ok := lower[key]
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		seen[key] = true
		out = append(out, AppEnvVar{
			PID:     pid,
			Process: name,
			Name:    cv.name,
			Value:   redactEnvValue(cv.class, val),
			Class:   cv.class,
			Ignored: cv.ignored,
			Note:    cv.note,
		})
	}
	return out
}

// redactEnvValue strips credential material a network env value can carry:
// URL userinfo ("http://user:pass@host" -> "http://host") for proxy/endpoint
// classes, and inline password directives for option strings. Everything else
// (host:port, bypass lists, CA-bundle paths) is safe to show verbatim.
func redactEnvValue(class EnvClass, val string) string {
	val = strings.TrimSpace(val)
	switch class {
	case ClassProxy, ClassEndpoint:
		return stripURLUserinfo(val)
	case ClassOption:
		return stripInlinePasswords(val)
	default:
		return val
	}
}

// stripURLUserinfo removes a "user:pass@" authority prefix from each token of a
// proxy value. Handles bare "user:pass@host:port" (no scheme) and comma/space
// separated multi-proxy forms.
func stripURLUserinfo(val string) string {
	fields := strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' })
	if len(fields) == 0 {
		return val
	}
	for i, f := range fields {
		fields[i] = stripOneUserinfo(f)
	}
	sep := " "
	if strings.Contains(val, ",") {
		sep = ","
	}
	return strings.Join(fields, sep)
}

func stripOneUserinfo(token string) string {
	scheme := ""
	rest := token
	if idx := strings.Index(token, "://"); idx >= 0 {
		scheme = token[:idx+3]
		rest = token[idx+3:]
	}
	at := strings.LastIndexByte(rest, '@')
	if at < 0 {
		return token
	}
	// Only treat it as userinfo when the part before '@' looks like creds
	// (contains a ':') — otherwise leave the token untouched.
	if !strings.Contains(rest[:at], ":") {
		return token
	}
	return scheme + "***@" + rest[at+1:]
}

// stripInlinePasswords redacts -Dhttp.proxyPassword=... / password=... tokens
// in an options string while keeping the proxy host/port visible.
func stripInlinePasswords(val string) string {
	fields := strings.Fields(val)
	for i, f := range fields {
		low := strings.ToLower(f)
		if strings.Contains(low, "password=") || strings.Contains(low, "passwd=") {
			if eq := strings.IndexByte(f, '='); eq >= 0 {
				fields[i] = f[:eq+1] + "***"
			}
		}
	}
	return strings.Join(fields, " ")
}

// sortAppEnvVars gives the panel a stable order: by process name, then PID, then
// var name.
func sortAppEnvVars(vars []AppEnvVar) {
	sort.SliceStable(vars, func(i, j int) bool {
		if vars[i].Process != vars[j].Process {
			return vars[i].Process < vars[j].Process
		}
		if vars[i].PID != vars[j].PID {
			return vars[i].PID < vars[j].PID
		}
		return vars[i].Name < vars[j].Name
	})
}
