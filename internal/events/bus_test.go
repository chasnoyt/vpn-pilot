package events

import "testing"

func TestKindString(t *testing.T) {
	cases := []struct {
		k    Kind
		want string
	}{
		{Starting, "starting"},
		{Running, "running"},
		{Exited, "exited"},
		{Restarting, "restarting"},
		{Frozen, "frozen"},
		{Shutdown, "shutdown"},
		{ProfileSwitched, "profile-switched"},
		{ConfigChecked, "config-checked"},
		{ConfigError, "config-error"},
		{ProbeChecked, "probe-checked"},
		{TraceURLChecked, "trace-url-checked"},
		{RuntimeAlert, "runtime-alert"},
		{ClientUnavailable, "client-unavailable"},
		{Kind(99), "unknown"},
	}
	for _, tc := range cases {
		if got := tc.k.String(); got != tc.want {
			t.Errorf("Kind(%d).String() = %q, want %q", tc.k, got, tc.want)
		}
	}
}

func TestSourceString(t *testing.T) {
	cases := []struct {
		s    Source
		want string
	}{
		{SrcSupervisor, "supervisor"},
		{SrcSingBox, "singbox"},
		{SrcUI, "ui"},
		{SrcActivator, "activator"},
		{Source(99), "?"},
	}
	for _, tc := range cases {
		if got := tc.s.String(); got != tc.want {
			t.Errorf("Source(%d).String() = %q, want %q", tc.s, got, tc.want)
		}
	}
}

func TestEvent_ClientField(t *testing.T) {
	e := Event{Kind: Running, Client: "ov-home"}
	if e.Client != "ov-home" {
		t.Errorf("Event.Client = %q, want %q", e.Client, "ov-home")
	}
}

func TestEvent_ProfileField(t *testing.T) {
	e := Event{Kind: ProfileSwitched, Profile: "corp-full"}
	if e.Kind != ProfileSwitched || e.Profile != "corp-full" {
		t.Errorf("ProfileSwitched event: got kind=%v profile=%q", e.Kind, e.Profile)
	}
}

func TestLogEntry_ClientField(t *testing.T) {
	l := LogEntry{Msg: "x", Client: "ac-corp"}
	if l.Client != "ac-corp" {
		t.Errorf("LogEntry.Client = %q, want %q", l.Client, "ac-corp")
	}
}

func TestCommands_InterfaceDispatch(t *testing.T) {
	ch := make(chan Command, 6)
	ch <- CmdRestart{}
	ch <- CmdShutdown{}
	ch <- CmdSwitchProfile{Name: "corp-full"}
	ch <- CmdRestartClient{Name: "ov-home"}
	ch <- CmdRunDoctor{}
	ch <- CmdTraceURL{URL: "https://example.com"}

	if _, ok := (<-ch).(CmdRestart); !ok {
		t.Error("want CmdRestart")
	}
	if _, ok := (<-ch).(CmdShutdown); !ok {
		t.Error("want CmdShutdown")
	}
	sp, ok := (<-ch).(CmdSwitchProfile)
	if !ok || sp.Name != "corp-full" {
		t.Errorf("want CmdSwitchProfile{corp-full}, got %#v ok=%v", sp, ok)
	}
	rc, ok := (<-ch).(CmdRestartClient)
	if !ok || rc.Name != "ov-home" {
		t.Errorf("want CmdRestartClient{ov-home}, got %#v ok=%v", rc, ok)
	}
	if _, ok := (<-ch).(CmdRunDoctor); !ok {
		t.Error("want CmdRunDoctor")
	}
	tr, ok := (<-ch).(CmdTraceURL)
	if !ok || tr.URL != "https://example.com" {
		t.Errorf("want CmdTraceURL{https://example.com}, got %#v ok=%v", tr, ok)
	}
}

func TestLevelString(t *testing.T) {
	cases := []struct {
		l    Level
		want string
	}{
		{LvlDebug, "DEBUG"},
		{LvlInfo, "INFO"},
		{LvlWarn, "WARN"},
		{LvlError, "ERROR"},
		{Level(99), "?"},
	}
	for _, tc := range cases {
		if got := tc.l.String(); got != tc.want {
			t.Errorf("Level(%d).String() = %q, want %q", tc.l, got, tc.want)
		}
	}
}

func TestNewBus_Buffered(t *testing.T) {
	b := NewBus()
	if b == nil {
		t.Fatal("NewBus returned nil")
	}
	// Channels must be buffered so non-blocking sends in supervisor.emit don't deadlock.
	if cap(b.Events) == 0 {
		t.Error("Events channel should be buffered")
	}
	if cap(b.Logs) == 0 {
		t.Error("Logs channel should be buffered")
	}
}

// TestNewBus_BufferSizes pins the buffer depths (B115.4 audit). Emitters send
// state/log events with a non-blocking `select { ... default: }` — a deliberate
// producer-non-blocking design (invariant: "Bus is one-directional; producers
// push non-blocking") so a stalled consumer can never stall the supervisor or an
// activator loop. That makes the buffer depth the only thing standing between a
// bursty producer and a dropped event, so guard it against silent shrinking.
// The one state-changing event that must never be missed — ConfigError — is
// authoritative via its sibling STATE (configErrorActivator, Observe()ed every
// UI frame), not via the event; that path is pinned by
// TestBuildSingBoxForStart_ConfigErrorStateIsSibling.
func TestNewBus_BufferSizes(t *testing.T) {
	b := NewBus()
	if got := cap(b.Events); got < 64 {
		t.Errorf("Events buffer = %d, want >= 64 (shrinking raises drop risk under backpressure)", got)
	}
	if got := cap(b.Logs); got < 512 {
		t.Errorf("Logs buffer = %d, want >= 512 (log bursts must not drop under normal load)", got)
	}
}

func TestNewCommands_Buffered(t *testing.T) {
	c := NewCommands()
	if c == nil {
		t.Fatal("NewCommands returned nil")
	}
	if cap(c.In) == 0 {
		t.Error("Commands.In should be buffered")
	}
}
