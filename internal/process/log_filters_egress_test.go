package process

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// Real sing-box lines captured during a 2026-06-30 outage where the Karing
// underlay (SOCKS :3067) was down, so every egress dial refused. The hostnames
// live in the `dns: exchange failed for <host>` lines; the bare connection dial
// only names the loopback proxy port.
const (
	egGoogleDNSRefused = "\x1b[31mERROR\x1b[0m[70876] [\x1b[38;5;65m4208582449\x1b[0m 4ms] " +
		"dns: exchange failed for www.google.com. IN A: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."
	egGithubDNSRefused = "dns: exchange failed for github.com. IN A: dial tcp 127.0.0.1:3067: " +
		"connectex: No connection could be made because the target machine actively refused it."
	egLoopbackConnRefused = "\x1b[31mERROR\x1b[0m[1331] [\x1b[38;5;45m618293492\x1b[0m 10ms] " +
		"connection: open outbound connection: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."
	egNonLoopbackTimeout = "ERROR[8474] [2660921810 14ms] " +
		"connection: open outbound connection: dial tcp 203.0.113.19:443: i/o timeout"
	egCanceledDNS = "dns: exchange failed for example.com. IN A: dial tcp 127.0.0.1:3067: operation was canceled"
)

func TestEgressFailureParse_DNSRefusedAttributedToClient(t *testing.T) {
	f := newEgressFailureTallyLogFilter(map[int]string{3067: "karing"})

	host, cause, via, ok := f.parse(events.SrcSingBox, egGoogleDNSRefused)
	if !ok {
		t.Fatal("expected the DNS-exchange-failed line to match")
	}
	if host != "www.google.com" {
		t.Errorf("host=%q; want www.google.com (trailing dot stripped, ANSI removed)", host)
	}
	if cause != "underlay-down" {
		t.Errorf("cause=%q; want underlay-down (loopback proxy refused)", cause)
	}
	if via != "karing" {
		t.Errorf("via=%q; want karing (port 3067 mapped to the proxy client)", via)
	}

	// Same shape for github — the exact host from the user's incident.
	if h, _, _, ok := f.parse(events.SrcSingBox, egGithubDNSRefused); !ok || h != "github.com" {
		t.Errorf("github line: host=%q ok=%v; want github.com/true", h, ok)
	}
}

func TestEgressFailureParse_ViaFallsBackToPortWhenClientUnknown(t *testing.T) {
	f := newEgressFailureTallyLogFilter(nil) // no port->client mapping
	_, cause, via, ok := f.parse(events.SrcSingBox, egGoogleDNSRefused)
	if !ok || cause != "underlay-down" {
		t.Fatalf("cause=%q ok=%v; want underlay-down/true", cause, ok)
	}
	if via != ":3067" {
		t.Errorf("via=%q; want :3067 (port shown when no client maps to it)", via)
	}
}

func TestEgressFailureParse_NonLoopbackTimeout(t *testing.T) {
	f := newEgressFailureTallyLogFilter(nil)
	host, cause, via, ok := f.parse(events.SrcSingBox, egNonLoopbackTimeout)
	if !ok {
		t.Fatal("expected the non-loopback outbound dial timeout to match")
	}
	if host != "203.0.113.19:443" || cause != "timeout" || via != "" {
		t.Errorf("host=%q cause=%q via=%q; want 203.0.113.19:443 / timeout / \"\"", host, cause, via)
	}
}

func TestEgressFailureParse_SkipsHostlessLoopbackAndCancellation(t *testing.T) {
	f := newEgressFailureTallyLogFilter(map[int]string{3067: "karing"})

	// A bare loopback connection dial carries no recognisable destination host —
	// its host comes from the DNS line, so this one must NOT produce a row.
	if _, _, _, ok := f.parse(events.SrcSingBox, egLoopbackConnRefused); ok {
		t.Error("host-less loopback connection dial should not produce an egress-failure row")
	}
	// Cancellations are shutdown / context churn, not egress failures.
	if _, _, _, ok := f.parse(events.SrcSingBox, egCanceledDNS); ok {
		t.Error("canceled DNS exchange should not be tallied as an egress failure")
	}
	// Non-sing-box source never matches.
	if _, _, _, ok := f.parse(events.SrcSupervisor, egGoogleDNSRefused); ok {
		t.Error("non-singbox source should not match")
	}
}

func TestEgressFailureTally_GroupsByHostAndAgesOut(t *testing.T) {
	f := newEgressFailureTallyLogFilter(map[int]string{3067: "karing"})
	t0 := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)

	f.record("github.com", "underlay-down", "karing", false, t0)
	f.record("github.com", "underlay-down", "karing", false, t0.Add(2*time.Second))
	f.record("www.google.com", "underlay-down", "karing", false, t0.Add(time.Second))

	snap := f.snapshot(t0.Add(3 * time.Second))
	byHost := map[string]events.EgressFailureStat{}
	for _, s := range snap {
		byHost[s.Host] = s
	}
	if len(byHost) != 2 {
		t.Fatalf("want 2 host rows, got %d: %+v", len(byHost), snap)
	}
	gh := byHost["github.com"]
	if gh.Count != 2 {
		t.Errorf("github count=%d; want 2 (grouped by host)", gh.Count)
	}
	if !gh.First.Equal(t0) || !gh.Last.Equal(t0.Add(2*time.Second)) {
		t.Errorf("github window first=%v last=%v; want %v..%v", gh.First, gh.Last, t0, t0.Add(2*time.Second))
	}

	if got := f.snapshot(t0.Add(egressFailureWindow + time.Minute)); len(got) != 0 {
		t.Errorf("expected all hosts pruned after the window, got %+v", got)
	}
}

// Shapes of the 2026-10-03 23:55 start (names and addresses neutralised): corp
// names failed while their tunnels were still connecting (the OpenVPN TAP not
// up yet; the AnyConnect client's routes still held fail-closed).
const (
	egCorpDNSUnreachable = "ERROR[0007] [354875828 2ms] dns: exchange failed for jira.corp.example. IN A: " +
		"dial udp 192.0.2.15:53: connect: A socket operation was attempted to an unreachable host."
	egCorpDNSBlocked = "ERROR[0031] [1959994972 0ms] dns: exchange failed for wpad.corp2.example. IN A: operation not permitted"
	egCorpDNSTimeout = "dns: exchange failed for jira.corp.example. IN A: dial udp 192.0.2.15:53: i/o timeout"
)

type egressOwnerCall struct {
	host    string
	dnsName bool
}

func fakeEgressOwner(owners map[string]EgressOwner, calls *[]egressOwnerCall) func(string, bool) EgressOwner {
	return func(host string, dnsName bool) EgressOwner {
		*calls = append(*calls, egressOwnerCall{host, dnsName})
		return owners[host]
	}
}

func handleEgressLine(t *testing.T, f *egressFailureTallyLogFilter, line string) events.EgressFailureStat {
	t.Helper()
	b := events.NewBus()
	ctx, now := &logFilterContext{bus: b, source: events.SrcSingBox}, time.Date(2026, 10, 3, 23, 55, 32, 0, time.UTC)
	f.Handle(ctx, line, now)
	f.sendPending(ctx, now, true) // a second line within the interval waits
	e := <-b.Events
	for _, s := range e.EgressFailures {
		if strings.Contains(line, s.Host) {
			return s
		}
	}
	t.Fatalf("no tally row for %q in %+v", line, e.EgressFailures)
	return events.EgressFailureStat{}
}

func TestEgressFailureAttribute_ScopedClientNotReadyIsUnderlayDown(t *testing.T) {
	var calls []egressOwnerCall
	f := newEgressFailureTallyLogFilter(nil).withOwner(fakeEgressOwner(map[string]EgressOwner{
		"jira.corp.example":  {Client: "corp-ovpn", Scoped: true, Ready: false},
		"wpad.corp2.example": {Client: "corp-ac", Scoped: true, Ready: false},
	}, &calls))

	for _, tc := range []struct {
		line, via string
	}{
		{egCorpDNSUnreachable, "corp-ovpn"}, // "unreachable host" used to read as cause other
		{egCorpDNSBlocked, "corp-ac"},       // EPERM from the fail-closed block, ditto
	} {
		s := handleEgressLine(t, f, tc.line)
		if s.Cause != "underlay-down" || s.Via != tc.via || !s.Scoped {
			t.Errorf("%s: cause=%q via=%q scoped=%v; want underlay-down/%s/true", s.Host, s.Cause, s.Via, s.Scoped, tc.via)
		}
	}
	if len(calls) == 0 || !calls[0].dnsName {
		t.Errorf("owner calls=%+v; a DNS-line host must be asked as a DNS name", calls)
	}
}

func TestEgressFailureAttribute_ReadyClientKeepsCauseAndNamesVia(t *testing.T) {
	var calls []egressOwnerCall
	f := newEgressFailureTallyLogFilter(nil).withOwner(fakeEgressOwner(map[string]EgressOwner{
		"jira.corp.example": {Client: "corp-ovpn", Scoped: true, Ready: true},
	}, &calls))
	// The tunnel is up and its resolver still times out: a real failure, the
	// cause stays as observed.
	s := handleEgressLine(t, f, egCorpDNSTimeout)
	if s.Cause != "timeout" || s.Via != "corp-ovpn" || !s.Scoped {
		t.Errorf("cause=%q via=%q scoped=%v; want timeout/corp-ovpn/true", s.Cause, s.Via, s.Scoped)
	}
}

func TestEgressFailureAttribute_DialLineAskedByRouteWithoutPort(t *testing.T) {
	var calls []egressOwnerCall
	f := newEgressFailureTallyLogFilter(nil).withOwner(fakeEgressOwner(nil, &calls))
	s := handleEgressLine(t, f, egNonLoopbackTimeout)
	if len(calls) != 1 || calls[0] != (egressOwnerCall{"203.0.113.19", false}) {
		t.Errorf("owner calls=%+v; want one route lookup for 203.0.113.19", calls)
	}
	if s.Cause != "timeout" || s.Via != "" || s.Scoped {
		t.Errorf("no owner: cause=%q via=%q scoped=%v; want timeout/\"\"/false (unchanged)", s.Cause, s.Via, s.Scoped)
	}
}

func TestEgressFailureAttribute_LineEvidenceBeatsPrediction(t *testing.T) {
	var calls []egressOwnerCall
	// The config predicts corp-ovpn, but the line shows the query went to
	// karing's loopback port: the line is what happened.
	f := newEgressFailureTallyLogFilter(map[int]string{3067: "karing"}).withOwner(fakeEgressOwner(map[string]EgressOwner{
		"github.com": {Client: "corp-ovpn", Scoped: true, Ready: false},
	}, &calls))
	s := handleEgressLine(t, f, egGithubDNSRefused)
	if s.Cause != "underlay-down" || s.Via != "karing" || s.Scoped {
		t.Errorf("cause=%q via=%q scoped=%v; want underlay-down/karing/false", s.Cause, s.Via, s.Scoped)
	}
}

func TestEgressFailureHandle_ObserveOnlyAndEmitsSnapshot(t *testing.T) {
	b := events.NewBus()
	ctx := &logFilterContext{bus: b, source: events.SrcSingBox}
	f := newEgressFailureTallyLogFilter(map[int]string{3067: "karing"})
	t0 := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)

	if act := f.Handle(ctx, egGithubDNSRefused, t0); act != logFilterContinue {
		t.Fatalf("Handle returned %v; want logFilterContinue (observe-only, never consumes)", act)
	}
	select {
	case e := <-b.Events:
		if e.Kind != events.EgressFailureChecked {
			t.Fatalf("event kind=%v; want EgressFailureChecked", e.Kind)
		}
		if len(e.EgressFailures) != 1 || e.EgressFailures[0].Host != "github.com" {
			t.Errorf("snapshot=%+v; want one github.com row", e.EgressFailures)
		}
	default:
		t.Error("Handle did not publish an EgressFailureChecked snapshot")
	}
}
