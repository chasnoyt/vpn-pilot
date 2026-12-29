// Package hostpin keeps selected names reachable by their last known address
// while DNS does not answer for them (host_fallback, B266).
//
// Normal state: DNS answers, the guard only remembers the address each name
// resolves to. When the pilot's DNS stops returning an address for a name (no
// reply, NXDOMAIN, SERVFAIL — whatever broke: the resolver behind the tunnel,
// the tunnel's split-DNS rule, sing-box itself), the guard writes the
// remembered address into a marked block of the Windows hosts file, and takes
// it out again once DNS answers. The hosts file is used on purpose: Windows
// consults it before NRPT and before any resolver, so it works for every
// failure of the DNS path, including one inside the pilot.
//
// Recovery discipline:
//   - two independent signals before the write: DNS fails confirmTicks times in
//     a row AND the server at the remembered address completes a TLS handshake
//     with a certificate valid for that very name. A TCP connect would not do:
//     sing-box accepts a connection into the TUN before it dials (B133), and an
//     address can be handed to another host;
//   - DNS is asked directly over UDP, never through the Windows or Go resolver:
//     both read the hosts file first and would see our own entry as "DNS works";
//   - reversible: one marked block, removed on recovery, on a config without
//     host_fallback, and on exit; a block left by a crash is adopted on the next
//     start. Lines outside the block are never changed, and a name the user
//     already lists in hosts is left to the user.
//
// Not covered: names an application hands to a proxy port of the pilot
// (sing-box resolves those itself and does not read hosts), names without
// HTTPS on port 443, IPv6.
package hostpin

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/dnsprobe"
	"singbox-watchdog/internal/tunprobe"
	"singbox-watchdog/internal/winnet"
)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"

	// StateFileName keeps the remembered addresses next to the generated
	// sing-box config, so a start with DNS already broken still has them.
	StateFileName = "pilot-known-hosts.json"
)

var (
	// checkInterval paces the DNS checks: one UDP query per name, answered from
	// sing-box's cache most of the time.
	checkInterval = 15 * time.Second
	// confirmTicks consecutive observations flip a name either way, so one lost
	// datagram neither writes nor clears an entry.
	confirmTicks  = 2
	lookupTimeout = 2 * time.Second
	verifyTimeout = 4 * time.Second
)

// LogFn receives one guard log line.
type LogFn func(level, msg string)

// Settings is what the guard needs from the config.
type Settings struct {
	Names     []string // lower case, sorted, no trailing dot
	DNSServer string   // the pilot's own DNS, "ip:port"
	StatePath string
}

// SettingsForConfig derives the guard's settings; no names = nothing to keep.
func SettingsForConfig(cfg *config.Config, tunCIDR string) Settings {
	if cfg == nil || cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto || cfg.SingBox.EffectivePath == "" {
		return Settings{}
	}
	names := normalizeNames(cfg.HostFallback.Names)
	peer, ok := tunprobe.PeerAddress(tunCIDR)
	if len(names) == 0 || !ok {
		return Settings{}
	}
	return Settings{
		Names:     names,
		DNSServer: net.JoinHostPort(peer, "53"),
		StatePath: filepath.Join(filepath.Dir(cfg.SingBox.EffectivePath), StateFileName),
	}
}

func normalizeNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range in {
		n = normalizeName(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func normalizeName(n string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
}

type nameState struct {
	fails, oks int
	warned     bool // the "cannot help" line of this outage is out
}

// Guard owns the block in the hosts file.
type Guard struct {
	logf      LogFn
	hostsPath string
	lookup    func(ctx context.Context, server, name string) ([]netip.Addr, error)
	verify    func(ctx context.Context, addr netip.Addr, name string) error
	flush     func() error

	mu        sync.Mutex
	states    map[string]*nameState
	known     map[string]netip.Addr // last address DNS gave
	pinned    map[string]netip.Addr // entries of our block
	writeFail bool                  // the hosts write error of this episode is out
}

// New builds a guard over the live hosts file.
func New(logf LogFn) *Guard {
	if logf == nil {
		logf = func(string, string) {}
	}
	return &Guard{
		logf:      logf,
		hostsPath: defaultHostsPath(),
		lookup: func(ctx context.Context, server, name string) ([]netip.Addr, error) {
			return dnsprobe.LookupA(ctx, server, name, lookupTimeout)
		},
		verify: verifyTLS,
		flush:  winnet.FlushDNSCache,
		states: map[string]*nameState{},
		known:  map[string]netip.Addr{},
		pinned: map[string]netip.Addr{},
	}
}

func defaultHostsPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return ""
	}
	return filepath.Join(root, "System32", "drivers", "etc", "hosts")
}

// Acquire loads the remembered addresses and adopts a block left by a session
// that did not exit cleanly: its entries for names still configured stay until
// DNS is seen working, the rest go.
func (g *Guard) Acquire(_ context.Context, s Settings) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hostsPath == "" {
		return
	}
	g.states = map[string]*nameState{}
	g.known = loadKnown(s.StatePath)
	g.pinned = map[string]netip.Addr{}
	body, err := os.ReadFile(g.hostsPath)
	if err != nil {
		if len(s.Names) > 0 {
			g.logf(LevelWarn, fmt.Sprintf("host fallback: hosts file is not readable: %v", err))
		}
		return
	}
	wanted := map[string]bool{}
	for _, n := range s.Names {
		wanted[n] = true
	}
	_, block, err := splitHosts(body)
	if err != nil {
		g.logf(LevelWarn, "host fallback: "+err.Error())
		return
	}
	for name, addr := range block {
		if wanted[name] {
			g.pinned[name] = addr
		}
	}
	if len(block) > 0 {
		g.syncHosts(nil)
	}
	if len(s.Names) > 0 {
		g.logf(LevelInfo, fmt.Sprintf("host fallback: watching %d name(s), %d with a known address", len(s.Names), g.knownCount(s.Names)))
	}
}

func (g *Guard) knownCount(names []string) int {
	n := 0
	for _, name := range names {
		if g.known[name].IsValid() {
			n++
		}
	}
	return n
}

// Watch checks the names until ctx ends.
func (g *Guard) Watch(ctx context.Context, s Settings) {
	if len(s.Names) == 0 || g.hostsPath == "" {
		return
	}
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()
	for {
		g.check(ctx, s)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Release removes the block. Call after the watch loop has ended.
func (g *Guard) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hostsPath == "" {
		return
	}
	// By the file, not by g.pinned: a pass cancelled between its verdict and
	// its write leaves the two different.
	g.pinned = map[string]netip.Addr{}
	g.syncHosts(nil)
}

type lookupResult struct {
	addrs []netip.Addr
	err   error
}

// check is one pass: ask DNS for every name, then settle each verdict.
func (g *Guard) check(ctx context.Context, s Settings) {
	results := make([]lookupResult, len(s.Names))
	var wg sync.WaitGroup
	for i, name := range s.Names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := g.lookup(ctx, s.DNSServer, name)
			results[i] = lookupResult{addrs: addrs, err: err}
		}()
	}
	wg.Wait()
	g.mu.Lock()
	defer g.mu.Unlock()
	// Under the lock: a cancelled lookup says nothing about DNS, and a pass that
	// lost the race to Release must not put the block back.
	if ctx.Err() != nil {
		return
	}
	body, err := os.ReadFile(g.hostsPath)
	if err != nil {
		return
	}
	rest, _, err := splitHosts(body)
	if err != nil {
		return // reported by Acquire
	}
	theirs := hostNames(rest)

	var notes []hostNote
	learned := false
	for i, name := range s.Names {
		st := g.states[name]
		if st == nil {
			st = &nameState{}
			g.states[name] = st
		}
		res := results[i]
		if res.err == nil && g.learn(name, res.addrs) {
			learned = true
		}
		if theirs[name] {
			delete(g.pinned, name)
			delete(g.states, name)
			continue
		}
		if res.err == nil {
			st.oks++
			st.fails, st.warned = 0, false
			if _, on := g.pinned[name]; on && st.oks >= confirmTicks {
				delete(g.pinned, name)
				notes = append(notes, hostNote{name, fmt.Sprintf("DNS answers again (%s)", res.addrs[0])})
			}
			continue
		}
		st.fails++
		st.oks = 0
		if _, on := g.pinned[name]; on || st.fails < confirmTicks {
			continue
		}
		addr := g.known[name]
		if !addr.IsValid() {
			g.warnOnce(st, fmt.Sprintf("host fallback: DNS gives no address for %s (%v) and none is remembered yet", name, res.err))
			continue
		}
		if verr := g.verify(ctx, addr, name); verr != nil {
			if ctx.Err() != nil {
				return
			}
			g.warnOnce(st, fmt.Sprintf("host fallback: DNS gives no address for %s (%v); its last known address %s does not serve it either: %v", name, res.err, addr, verr))
			continue
		}
		g.pinned[name] = addr
		notes = append(notes, hostNote{name, fmt.Sprintf("DNS gives no address (%v), using the last known one, %s", res.err, addr)})
	}
	if learned {
		if err := saveKnown(s.StatePath, g.known); err != nil {
			g.logf(LevelWarn, fmt.Sprintf("host fallback: remembered addresses not saved: %v", err))
		}
	}
	g.syncHosts(notes)
}

func (g *Guard) warnOnce(st *nameState, msg string) {
	if !st.warned {
		st.warned = true
		g.logf(LevelWarn, msg)
	}
}

// learn remembers the address DNS gave for name and reports a change. An
// address that is still among the answers is kept (round robin). A public
// answer never replaces a private one: while a tunnel is down the public
// resolver may know the same name under its outside address, and that is not
// where the name lives once the tunnel is back.
func (g *Guard) learn(name string, addrs []netip.Addr) bool {
	old := g.known[name]
	var pick netip.Addr
	for _, a := range addrs {
		if a == old {
			return false
		}
		if !pick.IsValid() || (a.IsPrivate() && !pick.IsPrivate()) {
			pick = a
		}
	}
	if !pick.IsValid() || pick.IsUnspecified() || pick.IsLoopback() || (old.IsPrivate() && !pick.IsPrivate()) {
		return false
	}
	g.known[name] = pick
	return true
}

type hostNote struct {
	name, message string
}

// syncHosts makes our block match g.pinned, writing only on drift, and logs
// the transitions that led here.
func (g *Guard) syncHosts(notes []hostNote) {
	body, err := os.ReadFile(g.hostsPath)
	if err != nil {
		g.hostsWriteFailed(err)
		return
	}
	rest, block, err := splitHosts(body)
	if err != nil {
		g.hostsWriteFailed(err)
		return
	}
	// A mapping may predate crash recovery or appear during the TLS check.
	theirs := hostNames(rest)
	for name := range g.pinned {
		if theirs[name] {
			delete(g.pinned, name)
			delete(g.states, name)
		}
	}
	if !samePins(block, g.pinned) {
		if err := overwrite(g.hostsPath, joinHosts(rest, g.pinned)); err != nil {
			g.hostsWriteFailed(err)
			return
		}
		if err := g.flush(); err != nil && !errors.Is(err, winnet.ErrUnsupported) {
			g.logf(LevelWarn, fmt.Sprintf("host fallback: Windows DNS cache not flushed: %v", err))
		}
	}
	g.writeFail = false
	level := LevelInfo
	if len(g.pinned) > 0 {
		level = LevelWarn
	}
	for _, n := range notes {
		if !theirs[n.name] {
			g.logf(level, "host fallback: "+n.name+": "+n.message)
		}
	}
}

func (g *Guard) hostsWriteFailed(err error) {
	if g.writeFail {
		return
	}
	g.writeFail = true
	g.logf(LevelError, fmt.Sprintf("host fallback: hosts file not updated: %v", err))
}

func samePins(a, b map[string]netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// verifyTLS proves the server at addr still serves name: only the real
// endpoint can present a certificate for it. The chain is not checked —
// intranet hosts use a private CA — and nothing is sent after the handshake.
func verifyTLS(ctx context.Context, addr netip.Addr, name string) error {
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:         name,
		InsecureSkipVerify: true, //nolint:gosec // the host name is checked below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			return cs.PeerCertificates[0].VerifyHostname(name)
		},
	}}
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(addr.String(), "443"))
	if err != nil {
		return err
	}
	return conn.Close()
}

type stateFile struct {
	Version int                   `json:"version"`
	Hosts   map[string]netip.Addr `json:"hosts"`
}

func loadKnown(path string) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	if path == "" {
		return out
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var f stateFile
	if json.Unmarshal(body, &f) != nil {
		return out // rebuilt from the next DNS answers
	}
	for name, addr := range f.Hosts {
		if addr.Is4() {
			out[normalizeName(name)] = addr
		}
	}
	return out
}

func saveKnown(path string, known map[string]netip.Addr) error {
	if path == "" {
		return nil
	}
	body, err := json.MarshalIndent(stateFile{Version: 1, Hosts: known}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
