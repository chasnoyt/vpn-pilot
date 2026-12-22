//go:build e2e_full && windows

package harness

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// FullEnv carries the user-supplied configuration that drives Layer-2 cases.
// All fields are validated by LoadFullEnv; missing required fields trigger
// t.Skip with a self-contained instruction so the developer knows exactly
// what to fill in. Optional fields enable extra cases (OpenVPN reachability)
// without being required.
type FullEnv struct {
	// KaringPort is the port Karing's SOCKS proxy listens on. Required.
	KaringPort int

	// EgressReflectorURL is an HTTPS endpoint whose response body is the
	// caller's egress IP. Required (defaults to api.ipify.org if missing —
	// see envDefaults).
	EgressReflectorURL string

	// KaringEgressCIDR is the optional ground-truth CIDR(s) Karing's egress
	// must fall within. Empty means "skip the egress-CIDR assertion; trust
	// only clash-api outbound match for this case".
	KaringEgressCIDR []netip.Prefix

	// OpenVPNAdapter is the Windows adapter name driving the OpenVPN tunnel.
	// Empty means the OpenVPN cases are skipped entirely.
	OpenVPNAdapter string

	// OpenVPNTestHost / OpenVPNTestPort describe a corp-side TCP target the
	// test will attempt through the openvpn-corp-x outbound. Empty host
	// means the OpenVPN reachability case is skipped.
	OpenVPNTestHost string
	OpenVPNTestPort int
}

// LoadFullEnv reads .local/e2e.env then ./e2e.env, parses KEY=VALUE lines,
// applies defaults, and validates required fields. On any non-recoverable
// gap it calls t.Skip with a message that points at the example file. The
// test never fails for env reasons — only for genuine routing regressions.
func LoadFullEnv(t *testing.T) FullEnv {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", ".local", "e2e.env"),
		filepath.Join("..", "..", "e2e.env"),
	}
	var path string
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			path = c
			break
		}
	}
	if path == "" {
		t.Skipf("Layer-2 env not found. Copy internal/e2e/fixtures/e2e.env.example to .local/e2e.env (or ./e2e.env) and fill in values; checked: %v", candidates)
	}
	raw, err := readEnvFile(path)
	if err != nil {
		t.Fatalf("read env %s: %v", path, err)
	}
	envDefaults(raw)

	env := FullEnv{
		EgressReflectorURL: strings.TrimSpace(raw["EGRESS_REFLECTOR_URL"]),
		OpenVPNAdapter:     strings.TrimSpace(raw["OPENVPN_ADAPTER"]),
		OpenVPNTestHost:    strings.TrimSpace(raw["OPENVPN_TEST_HOST"]),
	}

	port, err := strconv.Atoi(strings.TrimSpace(raw["KARING_PORT"]))
	if err != nil || port <= 0 || port > 65535 {
		t.Skipf("KARING_PORT in %s is missing or invalid (got %q): %v", path, raw["KARING_PORT"], err)
	}
	env.KaringPort = port

	if env.EgressReflectorURL == "" {
		t.Skipf("EGRESS_REFLECTOR_URL is required in %s", path)
	}
	if !strings.HasPrefix(env.EgressReflectorURL, "https://") {
		t.Skipf("EGRESS_REFLECTOR_URL %q must start with https:// (the test does its own TLS handshake)", env.EgressReflectorURL)
	}

	if cidrs := strings.TrimSpace(raw["KARING_EGRESS_CIDR"]); cidrs != "" {
		for _, c := range strings.Split(cidrs, ",") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(c)
			if err != nil {
				if addr, errAddr := netip.ParseAddr(c); errAddr == nil {
					if addr.Is4() {
						prefix = netip.PrefixFrom(addr, 32)
					} else {
						prefix = netip.PrefixFrom(addr, 128)
					}
				} else {
					t.Fatalf("KARING_EGRESS_CIDR entry %q in %s is not a valid CIDR or IP: %v", c, path, err)
				}
			}
			env.KaringEgressCIDR = append(env.KaringEgressCIDR, prefix)
		}
	}

	if env.OpenVPNTestHost != "" {
		port, err := strconv.Atoi(strings.TrimSpace(raw["OPENVPN_TEST_PORT"]))
		if err != nil || port <= 0 || port > 65535 {
			t.Fatalf("OPENVPN_TEST_PORT must be 1..65535 (got %q): %v", raw["OPENVPN_TEST_PORT"], err)
		}
		env.OpenVPNTestPort = port
	}

	return env
}

// readEnvFile parses a KEY=VALUE file. Comments start with '#'; blank lines
// are skipped. Values are trimmed; quotes are NOT stripped — the user can
// embed spaces by writing them literally. Repeated keys take the last
// occurrence (a mild convenience for trial-and-error editing).
func readEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := map[string]string{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024), 1<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("%s:%d: missing '=' in %q", path, lineNo, line)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if key == "" {
			return nil, fmt.Errorf("%s:%d: empty key", path, lineNo)
		}
		out[key] = val
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// envDefaults fills conservative defaults for fields with widely-applicable
// values, so the user's e2e.env can be minimal.
func envDefaults(raw map[string]string) {
	if _, ok := raw["EGRESS_REFLECTOR_URL"]; !ok || strings.TrimSpace(raw["EGRESS_REFLECTOR_URL"]) == "" {
		raw["EGRESS_REFLECTOR_URL"] = "https://api.ipify.org"
	}
	if _, ok := raw["KARING_PORT"]; !ok || strings.TrimSpace(raw["KARING_PORT"]) == "" {
		raw["KARING_PORT"] = "3067"
	}
	if _, ok := raw["OPENVPN_TEST_PORT"]; !ok || strings.TrimSpace(raw["OPENVPN_TEST_PORT"]) == "" {
		raw["OPENVPN_TEST_PORT"] = "443"
	}
}

// EgressMatches reports whether the given IP literal falls within any of
// the configured KaringEgressCIDR prefixes. Returns true with an empty
// prefix list (meaning "user opted out of CIDR assertion").
func (e FullEnv) EgressMatches(ipLiteral string) bool {
	if len(e.KaringEgressCIDR) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipLiteral))
	if err != nil {
		return false
	}
	for _, p := range e.KaringEgressCIDR {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
