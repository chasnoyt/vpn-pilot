package dnscleanup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/dnsprobe"
)

// recordingLog accumulates log messages for assertions.
type recordingLog struct {
	mu    sync.Mutex
	lines []string
}

func (r *recordingLog) fn(level, msg string) {
	r.mu.Lock()
	r.lines = append(r.lines, level+":"+msg)
	r.mu.Unlock()
}

func (r *recordingLog) contains(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.lines {
		if strings.Contains(l, substr) {
			return true
		}
	}
	return false
}

// psStub is a programmable PS-shell-out replacement. Each command is
// matched against the keys (substring); the first match is the response.
// Use ordered slice to enforce sequence when needed.
type psStub struct {
	mu      sync.Mutex
	calls   []string
	respond func(cmd string) (string, error)
}

func (s *psStub) fn(ctx context.Context, cmd string) (string, error) {
	s.mu.Lock()
	s.calls = append(s.calls, cmd)
	s.mu.Unlock()
	if s.respond != nil {
		return s.respond(cmd)
	}
	return "", errors.New("psStub: no responder configured")
}

func (s *psStub) callCount(substr string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

// newTestCleaner returns a Cleaner with a tempdir-rooted lock path,
// a programmable PS stub, and elevated=true by default (override the
// returned Cleaner's elevatedFn after construction to test the
// not-elevated path).
func newTestCleaner(t *testing.T, respond func(cmd string) (string, error)) (*Cleaner, *recordingLog, *psStub) {
	t.Helper()
	dir := t.TempDir()
	rl := &recordingLog{}
	stub := &psStub{respond: respond}
	c := New(rl.fn, filepath.Join(dir, ".dns-cleanup.lock"))
	c.runPSFn = stub.fn
	c.nativeReads = false // adapter/DNS reads go through the stub
	// The DNS probe is a seam (Cleaner.probeFn), not a PowerShell command.
	// Render each probe call into the same stub's call log as
	//
	//	dns-probe ip=<ip> if=<ifIndex>
	//
	// so one responder still answers everything. Production binds probeFn to
	// nativeProbe: a real UDP socket pinned to the adapter under test.
	c.probeFn = func(ctx context.Context, ip string, ifIndex int) bool {
		out, err := stub.fn(ctx, fmt.Sprintf("dns-probe ip=%s if=%d", ip, ifIndex))
		return dnsprobe.Answered(out, err)
	}
	c.elevatedFn = func() (bool, error) { return true, nil }
	return c, rl, stub
}

// ---- AdaptersForConfig ----

func TestAdaptersForConfig_PicksTunnelWithAdapter(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing":   {Type: config.TypeProxy, Adapter: ""},
			"ovclient": {Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6"},
			"ac-corp":  {Type: config.TypeTunnel, Adapter: "Cisco AnyConnect Virtual Miniport Adapter for Windows x64"},
			"empty":    {Type: config.TypeTunnel, Adapter: ""},
		},
	}
	got := AdaptersForConfig(cfg)
	if len(got) != 2 {
		t.Fatalf("expected 2 adapters, got %d (%v)", len(got), got)
	}
	have := map[string]bool{}
	for _, a := range got {
		have[a] = true
	}
	if !have["OpenVPN TAP-Windows6"] || !have["Cisco AnyConnect Virtual Miniport Adapter for Windows x64"] {
		t.Fatalf("missing expected adapters: %v", got)
	}
}

func TestAdaptersForConfig_NilCfg(t *testing.T) {
	if got := AdaptersForConfig(nil); got != nil {
		t.Fatalf("nil cfg → expected nil, got %v", got)
	}
}

func TestAdaptersForConfig_Dedup(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"a": {Type: config.TypeTunnel, Adapter: "TAP-X"},
			"b": {Type: config.TypeTunnel, Adapter: "TAP-X"}, // duplicate alias
		},
	}
	got := AdaptersForConfig(cfg)
	if len(got) != 1 || got[0] != "TAP-X" {
		t.Fatalf("dedup failed: %v", got)
	}
}

// ---- Acquire paths ----

func TestAcquire_NotElevated_AbortsCleanly(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		t.Fatalf("no PS calls expected when not elevated, got %q", cmd)
		return "", nil
	})
	c.elevatedFn = func() (bool, error) { return false, nil }
	c.Acquire(context.Background(), []string{"alias"})
	if stub.callCount("") != 0 {
		t.Fatalf("no PS calls expected, got %d", stub.callCount(""))
	}
	if !rl.contains("NOT elevated") {
		t.Fatalf("expected 'NOT elevated' log line, got %v", rl.lines)
	}
}

func TestAcquire_AdapterUp_SkipsReset(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-NetAdapter") {
			return "Up|7", nil
		}
		t.Fatalf("unexpected PS call when adapter Up: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"alias"})
	if stub.callCount("Set-DnsClientServerAddress") != 0 {
		t.Fatalf("Reset DNS should not have been called for Up adapter")
	}
	if !rl.contains("is Up — DNS owned by VPN client") {
		t.Fatalf("expected skip-log, got %v", rl.lines)
	}
}

func TestAcquire_AdapterDisconnectedWithDNS_Resets(t *testing.T) {
	c, _, stub := newTestCleaner(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "InterfaceGuid"):
			// PS one-liner that resolves GUID for registry clear
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Disconnected|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53,10.205.0.52", nil
		case strings.Contains(cmd, "Set-DnsClientServerAddress") && strings.Contains(cmd, "ResetServerAddresses"):
			return "", nil
		case strings.Contains(cmd, "Set-ItemProperty"):
			// registry clear of NameServer/DhcpNameServer
			return "", nil
		case strings.Contains(cmd, "dns-probe"):
			// DNS reachability probe — all unreachable so cleanup proceeds
			return "no", nil
		case strings.Contains(cmd, "Clear-DnsClientCache"):
			return "", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"OpenVPN TAP-Windows6"})

	// Reset is one call — Set-DnsClientServerAddress -ResetServerAddresses
	// clears both address families in a single invocation (the cmdlet has
	// no -AddressFamily parameter).
	if got := stub.callCount("ResetServerAddresses"); got != 1 {
		t.Fatalf("expected 1 reset call, got %d", got)
	}
	// Verify no test command included AddressFamily on the Set cmdlet.
	if stub.callCount("Set-DnsClientServerAddress") > 0 && stub.callCount("AddressFamily") > 2 {
		t.Fatalf("Set-DnsClientServerAddress must NOT use -AddressFamily (cmdlet doesn't support it)")
	}

	// Lock file written with original DNS.
	data, err := os.ReadFile(c.lockPath)
	if err != nil {
		t.Fatalf("lock not written: %v", err)
	}
	var info LockInfo
	if err := json.Unmarshal(data, &info); err != nil {
		t.Fatalf("lock not valid JSON: %v", err)
	}
	if info.Schema != 1 {
		t.Fatalf("lock schema = %d, want 1", info.Schema)
	}
	orig := info.OriginalDNS["OpenVPN TAP-Windows6"]
	if len(orig) != 2 || orig[0] != "10.205.0.53" || orig[1] != "10.205.0.52" {
		t.Fatalf("original DNS not preserved: %v", orig)
	}
	// Every target stayed silent, so there is no positive to validate: the canary
	// must not be probed at all on this path.
	if n := stub.callCount(dnsprobe.CanaryIP); n != 0 {
		t.Fatalf("canary probed %d times on an all-silent path; it is only needed to validate a positive", n)
	}
}

// The healthy path: a DNS server answers and the canary stays silent, so the
// positive can be believed and the adapter's DNS is left alone.
func TestAcquire_DNSReachable_SkipsClear(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "InterfaceGuid"):
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Disconnected|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, dnsprobe.CanaryIP):
			return "no", nil // honest channel: TEST-NET-1 cannot answer
		case strings.Contains(cmd, "dns-probe"):
			return "ok", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"OpenVPN TAP-Windows6"})

	if n := stub.callCount("ResetServerAddresses"); n != 0 {
		t.Fatalf("a reachable DNS must not be cleared, but reset ran %d times", n)
	}
	if !rl.contains("verdict=reachable") {
		t.Fatalf("expected a reachable verdict in the log, got %v", rl.lines)
	}
	// The pin is the fix (B112): the probe must leave through the adapter whose
	// DNS is being judged (ifIndex 7 here), not through whatever the routing
	// table picks — which is sing-box's TUN, where port 53 is answered locally.
	if n := stub.callCount("dns-probe ip=10.205.0.53 if=7"); n != 1 {
		t.Fatalf("the probe must be pinned to the adapter under test (if=7), got %d such calls out of %v", n, stub.calls)
	}
	if n := stub.callCount("if=0"); n != 0 {
		t.Fatalf("ifIndex 0 hands the packet back to the routing table — that is the bug, not the fix (%d calls)", n)
	}
}

// B112: sing-box's TUN answers UDP:53 for every destination, so the probe reports
// "reachable" for a DNS server that does not exist. Measured on a live machine
// 2026-07-13: 192.168.99.99 and 172.16.99.99 both returned "ok".
//
// Cleanup must not act on that. It must also not pretend the adapter is fine --
// it must say, out loud and exactly once, that it has been suspended.
func TestAcquire_HijackedProbeChannel_SuspendsCleanup(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "InterfaceGuid"):
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Disconnected|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			return "ok", nil // hijacked: every destination answers, canary included
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"OpenVPN TAP-Windows6"})

	if n := stub.callCount("ResetServerAddresses"); n != 0 {
		t.Fatalf("an indeterminate verdict must not clear DNS, but reset ran %d times", n)
	}
	if !rl.contains("SUSPENDED") {
		t.Fatalf("a suspended cleaner must say so, got %v", rl.lines)
	}
	if !rl.contains("verdict=indeterminate") {
		t.Fatalf("expected an indeterminate verdict in the log, got %v", rl.lines)
	}
}

func TestAcquire_AdapterNotVisible_Skips(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-NetAdapter") {
			return "", errors.New("not found")
		}
		t.Fatalf("unexpected PS call after adapter-not-visible: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"missing"})
	if stub.callCount("ResetServerAddresses") != 0 {
		t.Fatalf("Reset should not be called for missing adapter")
	}
	if !rl.contains("not visible") {
		t.Fatalf("expected not-visible log, got %v", rl.lines)
	}
}

func TestAcquire_AdapterDisconnectedNoDNS_Skips(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Disconnected|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "", nil // empty DNS
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"alias"})
	if stub.callCount("ResetServerAddresses") != 0 {
		t.Fatalf("Reset should not be called when no DNS configured")
	}
	if !rl.contains("no DNS configured") {
		t.Fatalf("expected no-DNS log, got %v", rl.lines)
	}
}

func TestAcquire_ResetFails_Continues(t *testing.T) {
	c, rl, stub := newTestCleaner(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "alias-bad"):
			return "Disconnected|7", nil
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "alias-good"):
			return "Disconnected|8", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.0.0.1", nil
		case strings.Contains(cmd, "Set-DnsClientServerAddress") && strings.Contains(cmd, "InterfaceIndex 7"):
			return "", errors.New("simulated PS failure")
		case strings.Contains(cmd, "Set-DnsClientServerAddress") && strings.Contains(cmd, "InterfaceIndex 8"):
			return "", nil
		case strings.Contains(cmd, "Set-ItemProperty"):
			return "", nil
		case strings.Contains(cmd, "dns-probe"):
			// DNS reachability probe — return "no" so cleanup proceeds
			return "no", nil
		case strings.Contains(cmd, "Clear-DnsClientCache"):
			return "", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"alias-bad", "alias-good"})

	if !rl.contains("Reset DNS for \"alias-bad\" failed") {
		t.Fatalf("expected failure log for alias-bad, got %v", rl.lines)
	}
	// alias-good must still be processed.
	if stub.callCount("InterfaceIndex 8") < 2 {
		t.Fatalf("alias-good should still be reset despite alias-bad failure")
	}
}

// ---- Release ----

func TestRelease_DeletesLockOnly(t *testing.T) {
	c, _, stub := newTestCleaner(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Disconnected|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "8.8.8.8", nil
		case strings.Contains(cmd, "Set-DnsClientServerAddress"):
			return "", nil
		case strings.Contains(cmd, "Set-ItemProperty"):
			return "", nil
		case strings.Contains(cmd, "dns-probe"):
			// DNS reachability probe — return "no" so cleanup proceeds
			return "no", nil
		case strings.Contains(cmd, "Clear-DnsClientCache"):
			return "", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	c.Acquire(context.Background(), []string{"alias"})

	resetsBeforeRelease := stub.callCount("Set-DnsClientServerAddress")
	c.Release()

	// Release must NOT call Set-DnsClientServerAddress to restore.
	if got := stub.callCount("Set-DnsClientServerAddress"); got != resetsBeforeRelease {
		t.Fatalf("Release should not invoke Set-DnsClientServerAddress; before=%d after=%d", resetsBeforeRelease, got)
	}
	if _, err := os.Stat(c.lockPath); !os.IsNotExist(err) {
		t.Fatalf("lock file should be removed; err=%v", err)
	}
}

func TestRelease_Idempotent(t *testing.T) {
	c, _, _ := newTestCleaner(t, func(cmd string) (string, error) {
		return "", nil
	})
	// No Acquire — lock file does not exist.
	c.Release()
	c.Release()
	// Should not panic, should not error.
}

// ---- LockInfo round-trip ----

func TestLockInfo_RoundTripJSON(t *testing.T) {
	in := LockInfo{
		Schema:       1,
		WatchdogPID:  12345,
		WatchdogPath: `D:\test\watchdog.exe`,
		StartedAt:    "2026-05-27T15:30:00+03:00",
		OriginalDNS: map[string][]string{
			"OpenVPN TAP-Windows6": {"10.205.0.53", "10.205.0.52"},
			"Cisco":                {"10.0.0.1"},
		},
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out LockInfo
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Schema != in.Schema || out.WatchdogPID != in.WatchdogPID {
		t.Fatalf("round-trip mismatch: %+v vs %+v", in, out)
	}
	if len(out.OriginalDNS["OpenVPN TAP-Windows6"]) != 2 {
		t.Fatalf("DNS list lost: %v", out.OriginalDNS)
	}
}
