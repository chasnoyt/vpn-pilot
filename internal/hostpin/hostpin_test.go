package hostpin

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

const userHosts = "# my own lines\r\n127.0.0.1 kubernetes.docker.internal\r\n192.0.2.80\tgit.corp.example\r\n"

const (
	wiki = "wiki.corp.example"
	git  = "git.corp.example"
)

// fakeNet is DNS and the TLS check under the test's control.
type fakeNet struct {
	answers map[string][]netip.Addr // missing = NXDOMAIN
	serving map[string]netip.Addr   // name -> the address that serves it
	checks  int
}

type harness struct {
	*Guard
	net     *fakeNet
	path    string
	state   Settings
	log     []string
	flushes int
}

func newHarness(t *testing.T, hosts string, names ...string) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{
		net:   &fakeNet{answers: map[string][]netip.Addr{}, serving: map[string]netip.Addr{}},
		path:  filepath.Join(dir, "hosts"),
		state: Settings{Names: names, DNSServer: "192.0.2.1:53", StatePath: filepath.Join(dir, StateFileName)},
	}
	if err := os.WriteFile(h.path, []byte(hosts), 0o644); err != nil {
		t.Fatal(err)
	}
	h.Guard = h.newGuard()
	return h
}

// newGuard is a fresh process over the same hosts and state files.
func (h *harness) newGuard() *Guard {
	g := New(func(level, msg string) { h.log = append(h.log, level+" "+msg) })
	g.hostsPath = h.path
	g.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
		if a := h.net.answers[name]; len(a) > 0 {
			return a, nil
		}
		return nil, errors.New("the DNS server answered NXDOMAIN")
	}
	g.verify = func(_ context.Context, addr netip.Addr, name string) error {
		h.net.checks++
		if h.net.serving[name] != addr {
			return errors.New("connection timed out")
		}
		return nil
	}
	g.flush = func() error { h.flushes++; return nil }
	return g
}

func (h *harness) ticks(n int) {
	for range n {
		h.check(context.Background(), h.state)
	}
}

func (h *harness) hosts(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (h *harness) logged(part string) int {
	n := 0
	for _, l := range h.log {
		if strings.Contains(l, part) {
			n++
		}
	}
	return n
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// The whole cycle: learn while DNS works, pin on the second failed check, take
// the entry out on the second good one — with the user's lines untouched.
func TestCheck_PinsWhileDNSIsBrokenAndRestoresTheFile(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.net.serving[wiki] = addr("10.0.0.5")
	h.Acquire(context.Background(), h.state)
	h.ticks(3)
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("hosts changed while DNS works:\n%s", got)
	}

	delete(h.net.answers, wiki)
	h.ticks(1)
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("one failed check already changed hosts:\n%s", got)
	}
	h.ticks(1)
	want := userHosts + blockBegin + "\r\n10.0.0.5\t" + wiki + "\r\n" + blockEnd + "\r\n"
	if got := h.hosts(t); got != want {
		t.Fatalf("hosts = %q\nwant  %q", got, want)
	}
	if h.flushes != 1 {
		t.Fatalf("DNS cache flushed %d times, want 1", h.flushes)
	}
	h.ticks(5)
	if h.flushes != 1 || h.logged("last known one") != 1 {
		t.Fatalf("a standing outage must not rewrite or repeat itself: flushes=%d log=%q", h.flushes, h.log)
	}

	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.ticks(1)
	if got := h.hosts(t); got != want {
		t.Fatalf("one good answer already removed the entry:\n%s", got)
	}
	h.ticks(1)
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("hosts after recovery = %q, want the original", got)
	}
	if h.flushes != 2 || h.logged("DNS answers again") != 1 {
		t.Fatalf("flushes=%d log=%q", h.flushes, h.log)
	}
}

// A lost datagram between good answers never adds up to an outage.
func TestCheck_SingleFailuresDoNotAccumulate(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.net.serving[wiki] = addr("10.0.0.5")
	for range 4 {
		h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
		h.ticks(1)
		delete(h.net.answers, wiki)
		h.ticks(1)
	}
	if got := h.hosts(t); got != userHosts || h.net.checks != 0 {
		t.Fatalf("checks=%d hosts=%q", h.net.checks, got)
	}
}

// Without the second signal nothing is written: the tunnel is down, or the
// address now belongs to somebody else. When the server appears, the entry is
// added although DNS never came back.
func TestCheck_NeedsTheServerToProveTheAddress(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.ticks(1)
	delete(h.net.answers, wiki)
	h.ticks(6)
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("pinned an address nobody serves:\n%s", got)
	}
	if h.logged("does not serve it either") != 1 {
		t.Fatalf("want one line per outage, log=%q", h.log)
	}
	h.net.serving[wiki] = addr("10.0.0.5")
	h.ticks(1)
	if !strings.Contains(h.hosts(t), "10.0.0.5\t"+wiki) {
		t.Fatalf("server is back, DNS is not: hosts=%q", h.hosts(t))
	}
}

func TestCheck_NoRememberedAddressSaysSoOnce(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.ticks(5)
	if h.hosts(t) != userHosts || h.logged("none is remembered yet") != 1 {
		t.Fatalf("log=%q", h.log)
	}
}

// A name the user maps by hand stays theirs, before and during our entry.
func TestCheck_LeavesTheUsersOwnNamesAlone(t *testing.T) {
	h := newHarness(t, userHosts, git, wiki)
	for _, n := range []string{git, wiki} {
		h.net.answers[n] = []netip.Addr{addr("10.0.0.5")}
		h.net.serving[n] = addr("10.0.0.5")
	}
	h.ticks(1)
	h.net.answers = map[string][]netip.Addr{}
	h.ticks(2)
	if got := h.hosts(t); strings.Count(got, git) != 1 || !strings.Contains(got, "10.0.0.5\t"+wiki) {
		t.Fatalf("hosts = %q", got)
	}
	// The user takes the second name over while we hold it.
	withWiki := strings.Replace(h.hosts(t), "# my own lines\r\n", "# my own lines\r\n192.0.2.81 "+wiki+"\r\n", 1)
	if err := os.WriteFile(h.path, []byte(withWiki), 0o644); err != nil {
		t.Fatal(err)
	}
	h.ticks(1)
	if got := h.hosts(t); strings.Contains(got, blockBegin) || !strings.Contains(got, "192.0.2.81 "+wiki) {
		t.Fatalf("our entry must give way to the user's: %q", got)
	}
}

// A restart in the middle of an outage: the block of the dead session is
// adopted, the remembered address survives, and recovery still cleans up.
func TestAcquire_AdoptsTheBlockOfACrashedSession(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.net.serving[wiki] = addr("10.0.0.5")
	h.ticks(1)
	delete(h.net.answers, wiki)
	h.ticks(2)
	pinned := h.hosts(t)

	h.Guard = h.newGuard()
	h.Acquire(context.Background(), h.state)
	if got := h.hosts(t); got != pinned {
		t.Fatalf("start during the outage changed hosts: %q", got)
	}
	if h.known[wiki] != addr("10.0.0.5") {
		t.Fatalf("remembered address lost: %v", h.known)
	}
	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.ticks(2)
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("hosts after recovery = %q", got)
	}
}

func TestAcquire_UserMappingOverridesCrashBlock(t *testing.T) {
	own := "192.0.2.10 " + wiki + "\r\n"
	body := joinHosts([]byte(own), map[string]netip.Addr{wiki: addr("192.0.2.11")})
	h := newHarness(t, string(body), wiki)
	h.Acquire(context.Background(), h.state)
	if h.hosts(t) != own || len(h.pinned) != 0 {
		t.Fatal("adopted a stale pin over the user's mapping")
	}
}

func TestCheck_UserMappingAddedDuringVerification(t *testing.T) {
	h := newHarness(t, "", wiki)
	h.known[wiki] = addr("192.0.2.11")
	own := "192.0.2.10 " + wiki + "\n"
	h.verify = func(context.Context, netip.Addr, string) error {
		return os.WriteFile(h.path, []byte(own), 0o644)
	}
	h.ticks(2)
	if h.hosts(t) != own || len(h.pinned) != 0 || h.logged("using the last known one") != 0 {
		t.Fatal("reported or installed a pin after the user took over")
	}
}

func TestCheck_UserMappingBreaksFailureStreak(t *testing.T) {
	h := newHarness(t, "", wiki)
	h.known[wiki] = addr("192.0.2.11")
	h.net.serving[wiki] = h.known[wiki]
	h.ticks(1)
	if err := os.WriteFile(h.path, []byte("192.0.2.10 "+wiki+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.net.answers[wiki] = []netip.Addr{h.known[wiki]}
	h.ticks(1)
	if err := os.WriteFile(h.path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	delete(h.net.answers, wiki)
	h.ticks(1)
	if h.hosts(t) != "" || h.net.checks != 0 {
		t.Fatal("counted DNS failures separated by a successful answer")
	}
	h.ticks(1)
	if h.pinned[wiki] != h.known[wiki] {
		t.Fatal("two fresh failures did not restore the pin")
	}
}

func TestCheck_UserMappingAfterUTF8BOM(t *testing.T) {
	own := "\ufeff192.0.2.10 " + wiki + "\r\n"
	h := newHarness(t, own, wiki)
	h.known[wiki] = addr("192.0.2.11")
	h.net.serving[wiki] = h.known[wiki]
	h.ticks(2)
	if h.hosts(t) != own {
		t.Fatal("ignored the user's first mapping after a UTF-8 BOM")
	}
}

// A config that no longer lists the name (or lists none) drops the block.
func TestAcquire_DropsEntriesTheConfigNoLongerHas(t *testing.T) {
	block := blockBegin + "\r\n10.0.0.5\t" + wiki + "\r\n" + blockEnd + "\r\n"
	h := newHarness(t, userHosts+block)
	h.Acquire(context.Background(), Settings{})
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("hosts = %q", got)
	}
}

func TestRelease_RemovesTheBlock(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.net.serving[wiki] = addr("10.0.0.5")
	h.ticks(1)
	delete(h.net.answers, wiki)
	h.ticks(2)
	// Cancelled between the verdict and the write: the memory is already
	// clean, the file is not.
	h.pinned = map[string]netip.Addr{}
	h.Release()
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("hosts = %q", got)
	}
	flushes := h.flushes
	h.Release()
	if h.flushes != flushes {
		t.Fatal("a second release touched the system again")
	}
}

// A pass that was still waiting for DNS when the pilot stopped must not write
// the block back after Release removed it.
func TestCheck_FinishedAfterReleaseWritesNothing(t *testing.T) {
	h := newHarness(t, userHosts, wiki)
	h.net.answers[wiki] = []netip.Addr{addr("10.0.0.5")}
	h.net.serving[wiki] = addr("10.0.0.5")
	h.ticks(1)
	delete(h.net.answers, wiki)
	h.ticks(1)
	ctx, cancel := context.WithCancel(context.Background())
	lookup := h.lookup
	h.lookup = func(c context.Context, server, name string) ([]netip.Addr, error) {
		cancel()
		h.Release()
		return lookup(c, server, name)
	}
	h.check(ctx, h.state)
	if got := h.hosts(t); got != userHosts {
		t.Fatalf("hosts = %q", got)
	}
}

func TestLearn_KeepsThePrivateAddressOfTheName(t *testing.T) {
	g := New(nil)
	steps := []struct {
		answers string
		want    string
	}{
		{"203.0.113.7", "203.0.113.7"},       // first sight, public
		{"203.0.113.9,10.0.0.5", "10.0.0.5"}, // private wins
		{"203.0.113.7", "10.0.0.5"},          // outside view during an outage
		{"10.0.0.53,10.0.0.5", "10.0.0.5"},   // round robin
		{"10.0.0.53", "10.0.0.53"},           // moved
		{"0.0.0.0", "10.0.0.53"},             // sinkhole
		{"127.0.0.1", "10.0.0.53"},           // sinkhole
	}
	for _, s := range steps {
		var addrs []netip.Addr
		for _, a := range strings.Split(s.answers, ",") {
			addrs = append(addrs, addr(a))
		}
		g.learn(wiki, addrs)
		if g.known[wiki] != addr(s.want) {
			t.Fatalf("after %s known = %s, want %s", s.answers, g.known[wiki], s.want)
		}
	}
}

func TestHostsFile_KeepsForeignContentByteForByte(t *testing.T) {
	pins := map[string]netip.Addr{wiki: addr("10.0.0.5")}
	for name, rest := range map[string]string{
		"crlf":       userHosts,
		"lf":         "127.0.0.1 a\n# x\n",
		"cp1251":     "# \xef\xf0\xe8\xe2\xe5\xf2\r\n10.1.1.1 b\r\n",
		"empty":      "",
		"tail after": userHosts,
	} {
		body := joinHosts([]byte(rest), pins)
		if name == "tail after" {
			body = append(body, "10.9.9.9 added.later\r\n"...)
			rest += "10.9.9.9 added.later\r\n"
		}
		got, block, err := splitHosts(body)
		if err != nil || string(got) != rest || block[wiki] != pins[wiki] || len(block) != 1 {
			t.Errorf("%s: rest=%q block=%v err=%v", name, got, block, err)
		}
	}
	// A file without a final newline gets one; nothing else moves.
	got, _, _ := splitHosts(joinHosts([]byte("127.0.0.1 a"), pins))
	if string(got) != "127.0.0.1 a\r\n" {
		t.Errorf("no final newline: %q", got)
	}
	// Half a block is not ours to guess about.
	if rest, _, err := splitHosts([]byte(userHosts + blockBegin + "\r\n10.0.0.5 x.y\r\n")); err == nil || !strings.HasPrefix(string(rest), userHosts) {
		t.Errorf("broken block: err=%v", err)
	}
}

func TestSettingsForConfig(t *testing.T) {
	cfg := &config.Config{
		SingBox:      config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, EffectivePath: filepath.Join("bin", "sing-box", "out.json")},
		HostFallback: config.HostFallback{Names: []string{"Wiki.Corp.Example.", git, wiki, " "}},
	}
	s := SettingsForConfig(cfg, "172.19.0.1/30")
	if strings.Join(s.Names, ",") != git+","+wiki || s.DNSServer != "172.19.0.2:53" || s.StatePath != filepath.Join("bin", "sing-box", StateFileName) {
		t.Fatalf("settings = %+v", s)
	}
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	if s := SettingsForConfig(cfg, "172.19.0.1/30"); len(s.Names) != 0 {
		t.Fatalf("manual mode must not watch: %+v", s)
	}
}
