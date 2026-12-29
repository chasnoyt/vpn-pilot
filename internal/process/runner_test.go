package process

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

// spawnDeadline bounds the tests that wait on a real child process. It is
// deliberately generous: starting cmd.exe on a loaded Windows box can take
// seconds, while the contract under test ("Run returns once the child exits",
// "the lifecycle events arrive") has no time component at all. A tight bound
// measures the machine, not the code — that is how this package started
// failing only inside a full `go test ./...` and teaching the reader to
// discount a red gate (B136). A genuine hang still fails here, and failing
// later is cheaper than failing wrongly.
const spawnDeadline = 60 * time.Second

func testBus() *events.Bus {
	return events.NewBus()
}

func drainBus(b *events.Bus, stop <-chan struct{}) {
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-b.Events:
			case <-b.Logs:
			}
		}
	}()
}

func TestRunner_ExitsOnChildCompletion(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus := testBus()
	stop := make(chan struct{})
	defer close(stop)
	drainBus(bus, stop)

	r := NewRunner(RunnerSpec{
		Name:            "exit-zero",
		Source:          events.SrcSupervisor,
		Path:            "cmd.exe",
		Args:            []string{"/c", "exit", "0"},
		StopSignal:      StopCtrlBreak,
		ShutdownTimeout: 2 * time.Second,
	}, bus, zerolog.Nop())

	done := make(chan error, 1)
	go func() { done <- r.Run(context.Background()) }()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v, want nil (clean exit)", err)
		}
	case <-time.After(spawnDeadline):
		t.Fatal("Run did not return after child exited")
	}
}

func TestRunner_CtxCancelStops(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus := testBus()
	stop := make(chan struct{})
	defer close(stop)
	drainBus(bus, stop)

	r := NewRunner(RunnerSpec{
		Name:            "long-running",
		Source:          events.SrcSupervisor,
		Path:            "cmd.exe",
		Args:            []string{"/c", "ping", "-n", "60", "127.0.0.1"},
		StopSignal:      StopKill, // ping doesn't honor CTRL_BREAK reliably; Kill keeps the test fast
		ShutdownTimeout: 2 * time.Second,
	}, bus, zerolog.Nop())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	// Give it a moment to start, then cancel.
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run returned %v on ctx cancel, want nil", err)
		}
	case <-time.After(spawnDeadline):
		t.Fatal("Run did not return after ctx cancel")
	}
}

func TestRunner_StartFailurePropagates(t *testing.T) {
	bus := testBus()
	stop := make(chan struct{})
	defer close(stop)
	drainBus(bus, stop)

	r := NewRunner(RunnerSpec{
		Name:            "nonexistent",
		Source:          events.SrcSupervisor,
		Path:            "this-binary-does-not-exist-xyz.exe",
		StopSignal:      StopKill,
		ShutdownTimeout: time.Second,
	}, bus, zerolog.Nop())

	err := r.Run(context.Background())
	if err == nil {
		t.Error("Run returned nil for missing binary, want error")
	}
}

func TestRunner_PreStartHookFires(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus := testBus()
	stop := make(chan struct{})
	defer close(stop)
	drainBus(bus, stop)

	fired := false
	r := NewRunner(RunnerSpec{
		Name:            "with-pre",
		Source:          events.SrcSupervisor,
		Path:            "cmd.exe",
		Args:            []string{"/c", "exit", "0"},
		StopSignal:      StopCtrlBreak,
		ShutdownTimeout: 2 * time.Second,
		PreStart: func(ctx context.Context) {
			fired = true
		},
	}, bus, zerolog.Nop())

	if err := r.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !fired {
		t.Error("PreStart hook did not fire")
	}
}

func TestRunner_EmitsLifecycleEvents(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus := testBus()

	r := NewRunner(RunnerSpec{
		Name:            "emit-check",
		Client:          "test-client",
		Source:          events.SrcSupervisor,
		Path:            "cmd.exe",
		Args:            []string{"/c", "exit", "0"},
		StopSignal:      StopCtrlBreak,
		ShutdownTimeout: 2 * time.Second,
	}, bus, zerolog.Nop())

	done := make(chan error, 1)
	go func() { done <- r.Run(context.Background()) }()

	seen := map[events.Kind]bool{}
	deadline := time.After(spawnDeadline)
loop:
	for {
		select {
		case ev := <-bus.Events:
			if ev.Client != "test-client" {
				t.Errorf("event %v has Client=%q, want %q", ev.Kind, ev.Client, "test-client")
			}
			seen[ev.Kind] = true
			if seen[events.Starting] && seen[events.Running] && seen[events.Exited] {
				break loop
			}
		case <-bus.Logs:
			// drain
		case <-deadline:
			t.Fatalf("timed out; saw only %v", seen)
		}
	}

	select {
	case <-done:
	case <-time.After(spawnDeadline):
		t.Fatal("Run did not return after events seen")
	}
}

func TestPipedLogLevel_SingBoxParsesANSIStderrInfo(t *testing.T) {
	msg := "\x1b[36mINFO\x1b[0m[0006] [372925077 0ms] inbound/tun[tun-in]: inbound packet connection"
	if got := pipedLogLevel(events.SrcSingBox, events.LvlWarn, msg); got != events.LvlInfo {
		t.Fatalf("pipedLogLevel = %v, want LvlInfo", got)
	}
}

func TestPipedLogLevel_NonSingBoxKeepsStreamLevel(t *testing.T) {
	if got := pipedLogLevel(events.SrcSupervisor, events.LvlWarn, "INFO[0001] hello"); got != events.LvlWarn {
		t.Fatalf("non-sing-box pipedLogLevel = %v, want fallback LvlWarn", got)
	}
}

func testLogFilterCtx(bus *events.Bus) *logFilterContext {
	return &logFilterContext{
		log:    zerolog.Nop(),
		bus:    bus,
		source: events.SrcSingBox,
	}
}

func logFilterDropped(action logFilterAction) bool {
	return action == logFilterDrop
}

func TestPacketLogFilterPolicies(t *testing.T) {
	packet := "\x1b[36mINFO\x1b[0m[0006] inbound/tun[tun-in]: inbound packet connection to 172.19.0.2:53"
	if !isSingBoxPacketLog(packet) {
		t.Fatal("expected packet log to be detected")
	}

	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	now := time.Now()
	drop := newPacketLogFilter("drop")
	if !logFilterDropped(drop.Handle(ctx, packet, now)) {
		t.Fatal("drop policy should consume packet logs")
	}
	select {
	case got := <-bus.Logs:
		t.Fatalf("drop policy emitted log: %+v", got)
	default:
	}

	pass := newPacketLogFilter("pass")
	if logFilterDropped(pass.Handle(ctx, packet, now)) {
		t.Fatal("pass policy should not consume packet logs")
	}

	emptyDefault := newPacketLogFilter("")
	if !logFilterDropped(emptyDefault.Handle(ctx, packet, now)) {
		t.Fatal("empty policy should default to drop and consume packet logs")
	}
	emptyDefault.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		t.Fatalf("empty/drop default emitted log: %+v", got)
	default:
	}

	agg := newPacketLogFilter("aggregate")
	if !logFilterDropped(agg.Handle(ctx, packet, now)) {
		t.Fatal("aggregate policy should consume packet logs")
	}
	agg.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		if got.Msg != "suppressed 1 sing-box packet connection log lines" {
			t.Fatalf("aggregate summary = %q", got.Msg)
		}
	default:
		t.Fatal("aggregate policy did not emit summary on flush")
	}
}

func TestConnectionForciblyClosedFilter_MatchesUploadAndDownload(t *testing.T) {
	// Both directions and both inbound kinds (TUN tcp4 + http-bridge tcp)
	// should be caught — the matcher peg is just "forcibly closed" plus
	// "connection upload/download closed".
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{
			name: "http-bridge upload",
			msg:  "\x1b[31mERROR\x1b[0m[0411] [756501231 2m30s] connection: connection upload closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127: An existing connection was forcibly closed by the remote host.",
			want: true,
		},
		{
			name: "TUN inbound upload tcp4",
			msg:  "\x1b[31mERROR\x1b[0m[0411] [756501231 2m30s] connection: connection upload closed: raw-read tcp4 172.19.0.1:61405->172.19.0.2:10032: An existing connection was forcibly closed by the remote host.",
			want: true,
		},
		{
			name: "download direction",
			msg:  "\x1b[31mERROR\x1b[0m[0411] [756501231 2m30s] connection: connection download closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127: An existing connection was forcibly closed by the remote host.",
			want: true,
		},
		{
			name: "download local-abort WSAECONNABORTED (was leaking to TUI as ERROR) -- must match",
			msg:  "\x1b[31mERROR\x1b[0m[9420] [1564702808 4m2s] connection: connection download closed: raw read: An established connection was aborted by the software in your host machine.",
			want: true,
		},
		{
			name: "different close reason — DNS exchange — must NOT match",
			msg:  "ERROR[0007] dns: exchange failed for example.com.: i/o timeout",
			want: false,
		},
		{
			name: "missing forcibly-closed phrase — pool eviction — must NOT match",
			msg:  "ERROR[0411] connection: connection upload closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127: connection reset by peer",
			want: false,
		},
		{
			name: "http inbound: browser speculative connect closed before any request (system proxy on 18083) -- must match",
			msg:  "\x1b[31mERROR\x1b[0m[1234] inbound/http[http-bridge]: process connection from 127.0.0.1:52636: read http request: read tcp 127.0.0.1:18083->127.0.0.1:52636: use of closed network connection",
			want: true,
		},
		{
			name: "http inbound: tab navigated away mid-response (wsasend aborted) -- must match",
			msg:  "\x1b[31mERROR\x1b[0m[1234] [4143470840 48.46s] inbound/http[http-bridge]: process connection from 127.0.0.1:52346: write tcp 127.0.0.1:18083->127.0.0.1:52346: wsasend: An established connection was aborted by the software in your host machine.",
			want: true,
		},
		{
			name: "http inbound: client closed cleanly before sending a request (EOF) -- must match",
			msg:  "\x1b[31mERROR\x1b[0m[0049] [2327501733 166ms] inbound/http[http-bridge]: process connection from 127.0.0.1:54040: read http request: EOF",
			want: true,
		},
		{
			name: "http inbound: non-loopback peer -- must NOT match (keep configuration surprises visible)",
			msg:  "ERROR[1234] inbound/http[http-bridge]: process connection from 192.168.100.7:52636: read http request: read tcp 192.168.100.2:18083->192.168.100.7:52636: use of closed network connection",
			want: false,
		},
		{
			name: "http inbound: real handshake error from loopback -- must NOT match",
			msg:  "ERROR[1234] inbound/http[http-bridge]: process connection from 127.0.0.1:52636: read http request: malformed HTTP request \"\\x16\\x03\\x01\"",
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSingBoxClientConnectionRST(events.SrcSingBox, tc.msg); got != tc.want {
				t.Errorf("isSingBoxClientConnectionRST = %v, want %v\n  msg=%q", got, tc.want, tc.msg)
			}
		})
	}
	// Non-sing-box source must short-circuit even on a matching message.
	rst := "ERROR[0411] connection upload closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127: An existing connection was forcibly closed by the remote host."
	if isSingBoxClientConnectionRST(events.SrcSupervisor, rst) {
		t.Error("non-sing-box source should not match (avoid swallowing unrelated supervisor errors)")
	}
}

func TestConnectionForciblyClosedFilter_BurstAggregatedAndForwardedAsInfo(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newConnectionForciblyClosedLogFilter()
	now := time.Now()

	rst := "\x1b[31mERROR\x1b[0m[0411] connection: connection upload closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127: An existing connection was forcibly closed by the remote host."
	for i := 0; i < 5; i++ {
		if !logFilterDropped(f.Handle(ctx, rst, now)) {
			t.Fatalf("RST log %d should be dropped from the pipeline", i)
		}
	}
	// Nothing emitted yet — we are still inside the aggregate interval.
	select {
	case got := <-bus.Logs:
		t.Fatalf("filter emitted before interval elapsed: %+v", got)
	default:
	}

	// Flush should emit one INFO with the suppressed count.
	f.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo {
			t.Errorf("flush level = %v, want LvlInfo (these are not real errors)", got.Level)
		}
		if !strings.Contains(got.Msg, "suppressed 5") {
			t.Errorf("flush msg does not carry count: %q", got.Msg)
		}
	default:
		t.Fatal("flush emitted no summary")
	}

	// After flush the suppressed counter must reset — second Flush is a no-op.
	f.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		t.Fatalf("idempotent flush leaked log: %+v", got)
	default:
	}
}

func TestConnectionForciblyClosedFilter_NonMatchingPassesThrough(t *testing.T) {
	ctx := testLogFilterCtx(events.NewBus())
	f := newConnectionForciblyClosedLogFilter()
	// A real sing-box ERROR that is NOT the RST-close pattern must
	// propagate down the pipeline (return logFilterContinue) so the
	// existing localProxyFailureLogFilter / dnsFailureLogFilter can do
	// their thing.
	other := "\x1b[31mERROR\x1b[0m[0007] dial tcp 127.0.0.1:3067: connectex: No connection could be made."
	if act := f.Handle(ctx, other, time.Now()); act != logFilterContinue {
		t.Errorf("non-RST sing-box error should pass through (got %v)", act)
	}
}

func TestDNSLogFilterPolicies(t *testing.T) {
	dns := "\x1b[36mINFO\x1b[0m[0007] [641673777 5.10s] dns: cached A example.com. 8 IN A 192.0.2.1"
	if kind, ok := singBoxDNSTraceKind(dns); !ok || kind != "cached" {
		t.Fatalf("expected DNS trace to be detected as cached, got kind=%q ok=%v", kind, ok)
	}

	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	now := time.Now()
	drop := newDNSLogFilter("drop")
	if !logFilterDropped(drop.Handle(ctx, dns, now)) {
		t.Fatal("drop policy should consume DNS trace logs")
	}
	select {
	case got := <-bus.Logs:
		t.Fatalf("drop policy emitted log: %+v", got)
	default:
	}

	pass := newDNSLogFilter("pass")
	if logFilterDropped(pass.Handle(ctx, dns, now)) {
		t.Fatal("pass policy should not consume DNS trace logs")
	}

	emptyDefault := newDNSLogFilter("")
	if !logFilterDropped(emptyDefault.Handle(ctx, dns, now)) {
		t.Fatal("empty policy should default to drop and consume DNS trace logs")
	}
	emptyDefault.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		t.Fatalf("empty/drop default emitted log: %+v", got)
	default:
	}

	agg := newDNSLogFilter("aggregate")
	if !logFilterDropped(agg.Handle(ctx, dns, now)) {
		t.Fatal("aggregate policy should consume DNS trace logs")
	}
	exchanged := "\x1b[36mINFO\x1b[0m[0007] [641673777 5.10s] dns: exchanged A example.com. 60 IN A 192.0.2.1"
	if !logFilterDropped(agg.Handle(ctx, exchanged, now)) {
		t.Fatal("aggregate policy should consume exchanged DNS trace logs")
	}
	agg.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		want := "suppressed 2 sing-box DNS trace log lines (cached=1 exchanged=1)"
		if got.Msg != want {
			t.Fatalf("aggregate summary = %q, want %q", got.Msg, want)
		}
	default:
		t.Fatal("aggregate policy did not emit DNS summary on flush")
	}
}

func TestSingBoxShutdownDNSCancelDetection(t *testing.T) {
	msg := "\x1b[31mERROR\x1b[0m[1656] [4211073008 2.64s] dns: exchange failed for crl3.digicert.com. IN A: context canceled"
	if !isSingBoxShutdownDNSCancel(events.SrcSingBox, msg) {
		t.Fatal("expected sing-box DNS context-canceled shutdown line to be detected")
	}
	operationCanceled := "\x1b[31mERROR\x1b[0m[0120] dns: exchange failed for example.com. IN A: dial udp 1.1.1.1:53: operation was canceled"
	if !isSingBoxShutdownDNSCancel(events.SrcSingBox, operationCanceled) {
		t.Fatal("expected sing-box DNS operation-canceled shutdown line to be detected")
	}
	if isSingBoxShutdownDNSCancel(events.SrcSupervisor, msg) {
		t.Fatal("non-sing-box source should not be treated as shutdown DNS cancel")
	}
	if isSingBoxShutdownDNSCancel(events.SrcSingBox, "ERROR dns: exchange failed for example.com: i/o timeout") {
		t.Fatal("non-context-canceled DNS failures must stay visible")
	}
}

func TestSingBoxDNSExchangeFailureDetection(t *testing.T) {
	msg := "\x1b[31mERROR\x1b[0m[0034] dns: exchange failed for www.google.com. IN A: dial udp 1.1.1.1:53: i/o timeout"
	if !isSingBoxDNSExchangeFailure(events.SrcSingBox, msg) {
		t.Fatal("expected sing-box DNS exchange failure to be detected")
	}
	if isSingBoxDNSExchangeFailure(events.SrcSupervisor, msg) {
		t.Fatal("non-sing-box source should not emit runtime DNS alerts")
	}
	if isSingBoxDNSExchangeFailure(events.SrcSingBox, "INFO dns: exchanged A example.com. 60 IN A 192.0.2.1") {
		t.Fatal("successful DNS exchange trace must not be treated as a runtime alert")
	}
}

func TestSingBoxMalformedDNSPacketDetection(t *testing.T) {
	msg := "\x1b[31mERROR\x1b[0m[4340] [2996606738 5.47s] router: process DNS packet: unpack request: bad question name: dns: bad rdata"
	if !isSingBoxMalformedDNSPacket(events.SrcSingBox, msg) {
		t.Fatal("expected sing-box malformed DNS packet line to be detected")
	}
	if isSingBoxMalformedDNSPacket(events.SrcSupervisor, msg) {
		t.Fatal("non-sing-box source should not be treated as malformed DNS packet")
	}
	if isSingBoxMalformedDNSPacket(events.SrcSingBox, "ERROR dns: exchange failed for example.com. IN A: timeout") {
		t.Fatal("DNS exchange failures must not be treated as malformed packet logs")
	}
}

func TestSingBoxLocalProxyFailureEmitsTargetedRuntimeAlert(t *testing.T) {
	bus := events.NewBus()
	r := NewRunner(RunnerSpec{
		Source:             events.SrcSingBox,
		ProxyClientsByPort: map[int]string{3067: "karing"},
	}, bus, zerolog.Nop())
	msg := "\x1b[31mERROR\x1b[0m[0498] [776916240 28ms] router: process DNS packet: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."

	r.pipeLogs(strings.NewReader(msg+"\n"), events.LvlWarn)

	select {
	case ev := <-bus.Events:
		if ev.Kind != events.RuntimeAlert {
			t.Fatalf("event kind = %s, want runtime alert", ev.Kind)
		}
		if ev.RuntimeAlert.Client != "karing" || ev.RuntimeAlert.Field != "runtime.client.karing.proxy_down" {
			t.Fatalf("runtime alert not targeted at karing: %#v", ev.RuntimeAlert)
		}
		if !strings.Contains(ev.RuntimeAlert.Suggestion, "Karing proxy port 3067 is not reachable") {
			t.Fatalf("runtime alert suggestion = %q", ev.RuntimeAlert.Suggestion)
		}
	default:
		t.Fatal("expected targeted runtime alert")
	}
}

// isObservationalEvent reports whether an event kind is an observe-only snapshot
// the early log filters publish (egress-failure / handshake tallies). The
// runtime-alert tests below assert on the alert events those filters sit beside,
// so they skip these snapshots when reading the bus.
func isObservationalEvent(k events.Kind) bool {
	return k == events.EgressFailureChecked || k == events.ProxyHandshakeChecked
}

// recvActionableEvent returns the next non-observational event, discarding any
// observe-only snapshots. pipeLogs runs synchronously, so the actionable event
// (if any) is already queued; the deadline only guards against its absence.
func recvActionableEvent(bus *events.Bus, d time.Duration) (events.Event, bool) {
	timeout := time.After(d)
	for {
		select {
		case ev := <-bus.Events:
			if isObservationalEvent(ev.Kind) {
				continue
			}
			return ev, true
		case <-timeout:
			return events.Event{}, false
		}
	}
}

// expectNoActionableEvent fails if any non-observational event is queued. All
// events are already enqueued (pipeLogs is synchronous), so a non-blocking drain
// is sufficient.
func expectNoActionableEvent(t *testing.T, bus *events.Bus) {
	t.Helper()
	for {
		select {
		case ev := <-bus.Events:
			if isObservationalEvent(ev.Kind) {
				continue
			}
			t.Fatalf("unexpected actionable event: %#v", ev)
		default:
			return
		}
	}
}

func TestSingBoxLocalProxyFailureDuringTransitionSuppressesRuntimeAlert(t *testing.T) {
	bus := events.NewBus()
	r := NewRunner(RunnerSpec{
		Source:             events.SrcSingBox,
		ProxyClientsByPort: map[int]string{3067: "karing"},
		ProxyTransitionActive: func(client string, _ time.Time) bool {
			return client == "karing"
		},
	}, bus, zerolog.Nop())
	msg := "\x1b[31mERROR\x1b[0m[0240] [1382089793 35ms] dns: exchange failed for dns.msftncsi.com. IN AAAA: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."

	r.pipeLogs(strings.NewReader(msg+"\n"), events.LvlWarn)

	expectNoActionableEvent(t, bus)
	var logs []events.LogEntry
	for {
		select {
		case got := <-bus.Logs:
			logs = append(logs, got)
		default:
			goto done
		}
	}
done:
	if len(logs) != 2 {
		t.Fatalf("expected reconfiguring log and transition summary, got %+v", logs)
	}
	if !strings.Contains(logs[0].Msg, "Karing proxy is reconfiguring") {
		t.Fatalf("missing transition log: %+v", logs)
	}
	if !strings.Contains(logs[1].Msg, "suppressed 1 Karing proxy transition failures") {
		t.Fatalf("missing transition summary: %+v", logs)
	}
}

func TestSingBoxLocalProxyDNSFailureDoesNotEmitGenericDNSAlert(t *testing.T) {
	bus := events.NewBus()
	r := NewRunner(RunnerSpec{
		Source:             events.SrcSingBox,
		ProxyClientsByPort: map[int]string{3067: "karing"},
	}, bus, zerolog.Nop())
	msg := "\x1b[31mERROR\x1b[0m[0240] [1382089793 35ms] dns: exchange failed for dns.msftncsi.com. IN AAAA: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."

	r.pipeLogs(strings.NewReader(msg+"\n"), events.LvlWarn)

	ev, ok := recvActionableEvent(bus, time.Second)
	if !ok {
		t.Fatal("expected targeted runtime alert")
	}
	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert", ev.Kind)
	}
	if ev.RuntimeAlert.Field != "runtime.client.karing.proxy_down" || ev.RuntimeAlert.Client != "karing" {
		t.Fatalf("runtime alert should be targeted proxy_down, got %#v", ev.RuntimeAlert)
	}
	expectNoActionableEvent(t, bus)
}

func TestSingBoxProxyTransportEOFEmitsTargetedRuntimeAlert(t *testing.T) {
	bus := events.NewBus()
	r := NewRunner(RunnerSpec{
		Source:             events.SrcSingBox,
		ProxyClientsByPort: map[int]string{3067: "karing"},
	}, bus, zerolog.Nop())
	lines := strings.Join([]string{
		"\x1b[36mINFO\x1b[0m[0058] [1773192064 0ms] outbound/socks[karing]: outbound connection to 1.1.1.1:443",
		"\x1b[31mERROR\x1b[0m[0058] [1773192064 1.32s] dns: exchange failed for dns.msftncsi.com. IN AAAA: EOF",
	}, "\n")

	r.pipeLogs(strings.NewReader(lines+"\n"), events.LvlWarn)

	ev, ok := recvActionableEvent(bus, time.Second)
	if !ok {
		t.Fatal("expected targeted runtime alert")
	}
	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert", ev.Kind)
	}
	if ev.RuntimeAlert.Field != "runtime.client.karing.proxy_transport" || ev.RuntimeAlert.Client != "karing" {
		t.Fatalf("runtime alert should be targeted proxy_transport, got %#v", ev.RuntimeAlert)
	}
	expectNoActionableEvent(t, bus)
}

func TestSingBoxLocalProxyFailureUnknownPortDoesNotEmitRuntimeAlert(t *testing.T) {
	bus := events.NewBus()
	r := NewRunner(RunnerSpec{
		Source:             events.SrcSingBox,
		ProxyClientsByPort: map[int]string{3067: "karing"},
	}, bus, zerolog.Nop())
	msg := "ERROR[0498] router: process DNS packet: dial tcp 127.0.0.1:10808: connectex: No connection could be made because the target machine actively refused it."

	r.pipeLogs(strings.NewReader(msg+"\n"), events.LvlWarn)

	select {
	case ev := <-bus.Events:
		t.Fatalf("unexpected runtime alert for unknown port: %#v", ev)
	default:
	}
}

// One DNS failure is a log line and a tally row, not a chip: it used to raise
// "runtime.singbox.dns" ("edit dns.servers => direct") that nothing cleared.
// Whether failures add up to an alert is the supervisor alarm's call, fed via
// OnEgressFailure.
func TestSingBoxDNSFailureIsLoggedAndHandedToTheAlarmNotAlerted(t *testing.T) {
	bus := events.NewBus()
	var got []EgressFailure
	r := NewRunner(RunnerSpec{Source: events.SrcSingBox, OnEgressFailure: func(f EgressFailure) { got = append(got, f) }}, bus, zerolog.Nop())
	msg := "\x1b[31mERROR\x1b[0m[0034] dns: exchange failed for www.google.com. IN A: dial udp 1.1.1.1:53: i/o timeout"

	r.pipeLogs(strings.NewReader(msg+"\n"), events.LvlWarn)

	if ev, ok := recvActionableEvent(bus, 300*time.Millisecond); ok {
		t.Fatalf("a single DNS failure raised a runtime alert: %#v", ev)
	}
	logged := false
	for len(bus.Logs) > 0 {
		if strings.Contains((<-bus.Logs).Msg, "dns: exchange failed") {
			logged = true
		}
	}
	if !logged {
		t.Error("the DNS failure itself was not logged")
	}
	if len(got) != 1 || got[0].Host != "www.google.com" || got[0].Cause != "timeout" || !got[0].DNSName {
		t.Errorf("handed to the alarm: %+v; want one www.google.com/timeout/DNS-name failure", got)
	}
}

func TestDNSFailureLogFilterAggregatesRepeatedFailures(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	now := time.Now()
	f := newDNSFailureLogFilter()
	first := "\x1b[31mERROR\x1b[0m[0034] dns: exchange failed for www.google.com. IN A: dial udp 1.1.1.1:53: i/o timeout"
	second := "\x1b[31mERROR\x1b[0m[0035] dns: exchange failed for dns.google.com. IN A: context deadline exceeded"
	// The filter now owns the level for this class: first occurrence is emitted
	// directly at WARN (so it is dropped from the pipeline), not forwarded.
	if !logFilterDropped(f.Handle(ctx, first, now)) {
		t.Fatal("first DNS failure should be emitted by the filter (dropped from pipeline)")
	}
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlWarn {
			t.Fatalf("first-occurrence level = %v, want warn (environmental, not a sing-box fault)", got.Level)
		}
	default:
		t.Fatal("expected first DNS failure to be emitted at WARN")
	}
	if !logFilterDropped(f.Handle(ctx, second, now)) {
		t.Fatal("repeated DNS failure should be suppressed")
	}
	f.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlWarn {
			t.Fatalf("summary level = %v, want warn", got.Level)
		}
		if got.Msg == "" || !strings.Contains(got.Msg, "suppressed 1 repeated sing-box DNS exchange failure log lines") {
			t.Fatalf("unexpected summary: %q", got.Msg)
		}
	default:
		t.Fatal("expected DNS failure summary")
	}
}

func TestLocalProxyFailureLogFilterAggregatesRepeatedFailures(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	now := time.Now()
	f := newLocalProxyFailureLogFilter()
	first := "\x1b[31mERROR\x1b[0m[0498] router: process DNS packet: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."
	second := "\x1b[31mERROR\x1b[0m[0499] router: process DNS packet: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it."
	if logFilterDropped(f.Handle(ctx, first, now)) {
		t.Fatal("first local proxy failure should pass through")
	}
	if !logFilterDropped(f.Handle(ctx, second, now)) {
		t.Fatal("repeated local proxy failure should be suppressed")
	}
	f.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlError {
			t.Fatalf("summary level = %v, want error", got.Level)
		}
		if got.Msg == "" || !strings.Contains(got.Msg, "suppressed 1 repeated sing-box local proxy failure log lines") {
			t.Fatalf("unexpected summary: %q", got.Msg)
		}
	default:
		t.Fatal("expected local proxy failure summary")
	}
}

// B73: Karing socks5 code=1 burst → single RuntimeAlert (alert-only).

func socks5RejectLine(connID string, ms int) string {
	return "\x1b[31mERROR\x1b[0m[34332] [\x1b[38;5;199m" + connID + "\x1b[0m " +
		strconv.Itoa(ms) + "ms] inbound/tun[tun-in]: socks5: request rejected, code=1"
}

func testSocks5LogFilterCtx(bus *events.Bus) *logFilterContext {
	ctx := testLogFilterCtx(bus)
	ctx.emitRuntimeAlert = func(_ time.Time, finding events.ConfigFinding) {
		select {
		case bus.Events <- events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: finding}:
		default:
		}
	}
	return ctx
}

func TestSocks5UpstreamRejectFilter_EmitsSingleAlertAtThreshold(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	// 12 lines within the 5-minute window — well above the threshold of 10.
	for i := 0; i < 12; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(1000000+i), 2), now.Add(time.Duration(i)*time.Second))
	}

	// Exactly one RuntimeAlert must be emitted (upsert — not one per line).
	var alerts []events.ConfigFinding
	for {
		select {
		case ev := <-bus.Events:
			if ev.Kind != events.RuntimeAlert {
				t.Fatalf("unexpected event kind: %s", ev.Kind)
			}
			alerts = append(alerts, ev.RuntimeAlert)
			continue
		default:
		}
		break
	}
	if len(alerts) != 1 {
		t.Fatalf("expected exactly 1 RuntimeAlert from a 12-line burst, got %d: %#v", len(alerts), alerts)
	}
	a := alerts[0]
	if a.Level != runtimeAlertLevelWarn {
		t.Fatalf("alert level = %d, want Warn", a.Level)
	}
	if a.Client != "karing" || a.Field != "underlay:karing:rejects" {
		t.Fatalf("alert not targeted at karing rejects field: %#v", a)
	}
	if !strings.Contains(a.Message, "Karing") || !strings.Contains(a.Message, "rejected") || !strings.Contains(a.Message, "last 5m") {
		t.Fatalf("alert message shape unexpected: %q", a.Message)
	}
	if !strings.Contains(a.Suggestion, "check Karing tunnel/endpoint health") {
		t.Fatalf("alert suggestion should point at Karing tunnel/endpoint health, got %q", a.Suggestion)
	}
}

// Every attributed rejection is also handed to the underlay resource watcher
// (proxyhealth), which correlates the rejection stream with that client's
// thread/handle curve. The sink must see ALL of them — not just the ones that
// cross the burst threshold — because the correlator applies its own window
// and threshold.
func TestSocks5UpstreamRejectFilter_FeedsCorrelationSink(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	var sunk []string
	ctx.onUpstreamReject = func(client string, _ time.Time) { sunk = append(sunk, client) }
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	for i := 0; i < 3; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(4000000+i), 2), now.Add(time.Duration(i)*time.Second))
	}
	if len(sunk) != 3 {
		t.Fatalf("correlation sink saw %d rejections, want 3", len(sunk))
	}
	for _, c := range sunk {
		if c != "karing" {
			t.Fatalf("sink client = %q, want karing", c)
		}
	}
}

// Self-induced rejections (our own profile switch / TUN handover) are gated out
// of the burst counter; they must not reach the correlator either, or the
// escalated "leaking AND refusing" verdict could fire on pilot's own noise.
func TestSocks5UpstreamRejectFilter_TransitionSkipsCorrelationSink(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	ctx.proxyTransitionActive = func(client string, _ time.Time) bool { return client == "karing" }
	sunk := 0
	ctx.onUpstreamReject = func(string, time.Time) { sunk++ }
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	for i := 0; i < 12; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(5000000+i), 2), now.Add(time.Duration(i)*time.Second))
	}
	if sunk != 0 {
		t.Fatalf("correlation sink saw %d rejections during a proxy transition, want 0", sunk)
	}
}

func TestSocks5UpstreamRejectFilter_NoAlertBelowThreshold(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	for i := 0; i < 5; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(2000000+i), 1), now.Add(time.Duration(i)*time.Second))
	}

	select {
	case ev := <-bus.Events:
		t.Fatalf("5 occurrences must not trigger the burst RuntimeAlert, got %#v", ev)
	default:
	}
}

// TestSocks5UpstreamRejectFilter_ProxyTransitionSuppresses pins the B73
// follow-up gate: while the orchestrator reports the proxy client as in
// transition (CmdSwitchProfile / TUN-handover), socks5 rejects are NOT
// counted toward the threshold. Without this gate a rapid profile-switch
// against a slow underlay would spuriously alert "Karing rejected N upstream
// connections" when the rejections were self-induced reconfigure noise.
func TestSocks5UpstreamRejectFilter_ProxyTransitionSuppresses(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	// Mark karing as in active transition for the duration of the test.
	ctx.proxyTransitionActive = func(client string, _ time.Time) bool {
		return client == "karing"
	}
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	// Same 12-line burst that TestSocks5UpstreamRejectFilter_EmitsSingleAlertAtThreshold
	// uses to trigger exactly one RuntimeAlert. With the transition gate
	// enabled, NONE of the 12 lines should be counted.
	for i := 0; i < 12; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(3000000+i), 2), now.Add(time.Duration(i)*time.Second))
	}

	select {
	case ev := <-bus.Events:
		t.Fatalf("burst during proxy-transition window must NOT alert, got %#v", ev)
	default:
	}
}

func TestSocks5UpstreamRejectFilter_ClearsAfterIdleWindow(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	// Burst → first emit.
	for i := 0; i < 12; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(3000000+i), 2), now.Add(time.Duration(i)*time.Second))
	}
	// Drain the warn alert.
	var alerts []events.ConfigFinding
	for {
		select {
		case ev := <-bus.Events:
			alerts = append(alerts, ev.RuntimeAlert)
			continue
		default:
		}
		break
	}
	if len(alerts) != 1 || alerts[0].Level != runtimeAlertLevelWarn {
		t.Fatalf("expected one warn alert before idle, got %#v", alerts)
	}

	// Jump past the window and feed an unrelated (non-reject) line so the
	// filter notices the burst has expired and emits the upsert-clear.
	idle := now.Add(socks5UpstreamRejectWindow + time.Minute)
	f.Handle(ctx, "INFO[0001] sing-box: started", idle)

	select {
	case ev := <-bus.Events:
		if ev.Kind != events.RuntimeAlert {
			t.Fatalf("expected RuntimeAlert clear, got %s", ev.Kind)
		}
		if ev.RuntimeAlert.Level != 0 || ev.RuntimeAlert.Field != "underlay:karing:rejects" || ev.RuntimeAlert.Client != "karing" {
			t.Fatalf("expected karing reject upsert-clear (level=0), got %#v", ev.RuntimeAlert)
		}
	default:
		t.Fatal("after idle window the filter must emit a RuntimeAlert clear so the attention chip disappears")
	}

	// Now a fresh burst should re-arm and re-emit (the active-alert tracking
	// is reset by the clear), proving the upsert/clear cycle is symmetric.
	for i := 0; i < 12; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(4000000+i), 2), idle.Add(time.Duration(i)*time.Second))
	}
	select {
	case ev := <-bus.Events:
		if ev.RuntimeAlert.Level != runtimeAlertLevelWarn {
			t.Fatalf("re-armed burst should emit warn, got %#v", ev.RuntimeAlert)
		}
	default:
		t.Fatal("re-armed burst should emit a fresh warn alert")
	}
}

func TestSocks5UpstreamRejectFilter_StaysWithinPipelineNeverDropsLines(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	action := f.Handle(ctx, socks5RejectLine("5000001", 1), now)
	if action != logFilterContinue {
		t.Fatalf("burst-detect must not drop or forward the line itself (pipeline-transparent), got %v", action)
	}
}

// dialFailureLine mirrors the two storm shapes measured live: the TCP dial
// timeout (2026-08-30 18:39) and the UDP listen-packet variant, both against
// the client's loopback port with the connectex reason tail.
func dialFailureLine(prefix string, port int) string {
	return "\x1b[31mERROR\x1b[0m[23446] [\x1b[38;5;198m3470260918\x1b[0m 1.40s] connection: " + prefix +
		": dial tcp 127.0.0.1:" + strconv.Itoa(port) + ": connectex: A connection attempt failed because the connected party did not properly respond after a period of time"
}

// Attributed flow failures — socks5 rejects AND loopback dial failures —
// feed the fail-closed early-arm sink with the line's own uptime stamp.
// Dial failures must NOT feed the B73 reject counter (different diagnoses).
func TestSocks5UpstreamRejectFilter_FeedsFlowFailureSink(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	type ev struct {
		client string
		uptime int64
	}
	var flows []ev
	var rejects int
	ctx.onUnderlayFlowFailure = func(client string, uptimeSec int64, _ time.Time) {
		flows = append(flows, ev{client, uptimeSec})
	}
	ctx.onUpstreamReject = func(string, time.Time) { rejects++ }
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	if action := f.Handle(ctx, dialFailureLine("open outbound connection", 3067), now); action != logFilterContinue {
		t.Fatalf("dial-failure branch must stay pipeline-transparent, got %v", action)
	}
	f.Handle(ctx, dialFailureLine("listen outbound packet connection", 3067), now)
	f.Handle(ctx, socks5RejectLine("7000001", 2), now)

	want := []ev{{"karing", 23446}, {"karing", 23446}, {"karing", 34332}}
	if len(flows) != len(want) {
		t.Fatalf("flow-failure sink saw %d events, want %d: %#v", len(flows), len(want), flows)
	}
	for i, w := range want {
		if flows[i] != w {
			t.Fatalf("flow[%d] = %#v, want %#v", i, flows[i], w)
		}
	}
	if rejects != 1 {
		t.Fatalf("reject correlation sink saw %d events, want 1 (dial failures must not count as rejects)", rejects)
	}
}

// Unknown loopback ports (the pilot's own inbounds, user tools) and
// transition windows never reach the flow-failure sink.
func TestUnderlayDialFailure_UnknownPortAndTransitionGated(t *testing.T) {
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	count := 0
	ctx.onUnderlayFlowFailure = func(string, int64, time.Time) { count++ }
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	f.Handle(ctx, dialFailureLine("open outbound connection", 18083), now)
	if count != 0 {
		t.Fatal("an unknown port must not be attributed to a client")
	}
	ctx.proxyTransitionActive = func(client string, _ time.Time) bool { return client == "karing" }
	f.Handle(ctx, dialFailureLine("open outbound connection", 3067), now)
	if count != 0 {
		t.Fatal("a reconfigure-window dial failure must not feed the early-arm counter")
	}
}

func TestSocks5UpstreamRejectFilter_AlertOnlyNoActiveRecovery(t *testing.T) {
	// Pin the alert-only contract documented in CLAUDE.md auto-recovery
	// (B16: wrong detection × active recovery >> no recovery). The B73
	// filter must NEVER restart, stop, or otherwise mutate the underlay
	// client. The only observable side-effect must be a RuntimeAlert event.
	bus := events.NewBus()
	ctx := testSocks5LogFilterCtx(bus)
	f := newSocks5UpstreamRejectLogFilter(map[int]string{3067: "karing"})
	now := time.Now()

	for i := 0; i < 30; i++ {
		f.Handle(ctx, socks5RejectLine(strconv.Itoa(6000000+i), 2), now.Add(time.Duration(i)*time.Second))
	}

	var nonAlert []events.Event
	for {
		select {
		case ev := <-bus.Events:
			if ev.Kind != events.RuntimeAlert {
				nonAlert = append(nonAlert, ev)
			}
			continue
		default:
		}
		break
	}
	if len(nonAlert) != 0 {
		t.Fatalf("B73 must be strictly alert-only — no non-RuntimeAlert events allowed, got %#v", nonAlert)
	}
}

func TestMalformedDNSPacketLogFilterAggregatesRepeatedFailures(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	now := time.Now()
	f := newMalformedDNSPacketLogFilter()
	first := "\x1b[31mERROR\x1b[0m[4340] [2996606738 5.47s] router: process DNS packet: unpack request: bad question name: dns: bad rdata"
	second := "\x1b[31mERROR\x1b[0m[4355] [1933411768 5.1s] router: process DNS packet: unpack request: bad question name: dns: buffer size too small"
	if logFilterDropped(f.Handle(ctx, first, now)) {
		t.Fatal("first malformed DNS packet should pass through")
	}
	if !logFilterDropped(f.Handle(ctx, second, now)) {
		t.Fatal("repeated malformed DNS packet should be suppressed")
	}
	f.Flush(ctx, now)
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlError {
			t.Fatalf("summary level = %v, want error", got.Level)
		}
		if got.Msg == "" || !strings.Contains(got.Msg, "suppressed 1 repeated sing-box malformed DNS packet log lines") {
			t.Fatalf("unexpected summary: %q", got.Msg)
		}
		if !strings.Contains(got.Msg, "buffer size too small") {
			t.Fatalf("summary should include last malformed reason, got %q", got.Msg)
		}
	default:
		t.Fatal("expected malformed DNS packet summary")
	}
}

func TestOutboundDialFailureFilter_Classifies(t *testing.T) {
	cases := []struct {
		name      string
		msg       string
		wantOK    bool
		wantClass string
		wantDest  string
	}{
		{
			name:      "i/o timeout -> timeout",
			msg:       "\x1b[31mERROR\x1b[0m[148025] [1288558730 5.0s] connection: open outbound connection: dial tcp 203.0.113.89:443: i/o timeout",
			wantOK:    true,
			wantClass: "timeout",
			wantDest:  "203.0.113.89:443",
		},
		{
			name:      "no such network interface -> no_iface",
			msg:       "\x1b[31mERROR\x1b[0m[148285] [3897684077 20ms] connection: open outbound connection: dial tcp 198.51.100.16:80: route ip+net : no such network interface",
			wantOK:    true,
			wantClass: "no_iface",
			wantDest:  "198.51.100.16:80",
		},
		{
			name:      "non-loopback refused -> refused",
			msg:       "\x1b[31mERROR\x1b[0m[0007] [12345 30ms] connection: open outbound connection: dial tcp 203.0.113.24:443: connectex: No connection could be made because the target machine actively refused it.",
			wantOK:    true,
			wantClass: "refused",
			wantDest:  "203.0.113.24:443",
		},
		{
			name:   "127.0.0.1 refused -> NOT handled here (owned by localProxyFailureLogFilter)",
			msg:    "\x1b[31mERROR\x1b[0m[148489] [2907835108 27ms] connection: open outbound connection: dial tcp 127.0.0.1:3067: connectex: No connection could be made because the target machine actively refused it.",
			wantOK: false,
		},
		{
			name:      "unknown reason -> other (keeps line, generic bucket)",
			msg:       "\x1b[31mERROR\x1b[0m[0009] [99 1ms] connection: open outbound connection: dial tcp 9.9.9.9:853: network is unreachable",
			wantOK:    true,
			wantClass: "other",
			wantDest:  "9.9.9.9:853",
		},
		{
			name:   "client-RST close is not a dial failure -> no match",
			msg:    "\x1b[31mERROR\x1b[0m[0411] connection: connection upload closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127: An existing connection was forcibly closed by the remote host.",
			wantOK: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest, class, _, ok := singBoxOutboundDialFailure(events.SrcSingBox, tc.msg)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (msg=%q)", ok, tc.wantOK, tc.msg)
			}
			if !tc.wantOK {
				return
			}
			if class != tc.wantClass {
				t.Errorf("class = %q, want %q", class, tc.wantClass)
			}
			if dest != tc.wantDest {
				t.Errorf("dest = %q, want %q", dest, tc.wantDest)
			}
		})
	}
	// Non-sing-box source must short-circuit even on a matching line.
	if _, _, _, ok := singBoxOutboundDialFailure(events.SrcSupervisor,
		"ERROR connection: open outbound connection: dial tcp 1.2.3.4:443: i/o timeout"); ok {
		t.Error("non-sing-box source should not match")
	}
}

func TestOutboundDialFailureFilter_RewordsFirstAndRollsUpRepeats(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	now := time.Now()
	f := newOutboundDialFailureLogFilter()
	line := "\x1b[31mERROR\x1b[0m[148025] [1288558730 5.0s] connection: open outbound connection: dial tcp 203.0.113.89:443: i/o timeout"

	// First occurrence: original dropped, reworded WARN emitted immediately.
	if !logFilterDropped(f.Handle(ctx, line, now)) {
		t.Fatal("first dial failure: raw line must be dropped (we emit reworded text)")
	}
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlWarn {
			t.Fatalf("first reworded line level = %v, want WARN (not a pilot error)", got.Level)
		}
		if strings.Contains(got.Msg, "open outbound connection") {
			t.Fatalf("reworded line still carries sing-box jargon: %q", got.Msg)
		}
		if !strings.Contains(got.Msg, "203.0.113.89:443") ||
			!strings.Contains(got.Msg, "timed out") ||
			!strings.Contains(got.Msg, "sing-box only reports it") {
			t.Fatalf("reworded line missing dest/cause/attribution: %q", got.Msg)
		}
	default:
		t.Fatal("first occurrence should emit a reworded WARN")
	}

	// Repeats within the interval are dropped and counted, not emitted.
	if !logFilterDropped(f.Handle(ctx, line, now.Add(time.Second))) {
		t.Fatal("repeat dial failure should be dropped")
	}
	select {
	case got := <-bus.Logs:
		t.Fatalf("repeat emitted before rollup interval: %+v", got)
	default:
	}

	// Flush emits a single WARN rollup carrying the count + last dest.
	f.Flush(ctx, now.Add(time.Second))
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlWarn {
			t.Fatalf("rollup level = %v, want WARN", got.Level)
		}
		if !strings.Contains(got.Msg, "suppressed 1 more timed-out outbound failures") {
			t.Fatalf("unexpected rollup: %q", got.Msg)
		}
		if !strings.Contains(got.Msg, "203.0.113.89:443") {
			t.Fatalf("rollup should include last dest: %q", got.Msg)
		}
	default:
		t.Fatal("expected a rollup summary after Flush")
	}
}
