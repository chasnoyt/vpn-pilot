package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func TestLastProgressMsg_PrefersLatestInfoOrAbove(t *testing.T) {
	m := newModel(3, make(chan events.Command, 4))
	m.appendLogs([]events.LogEntry{
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "config loaded"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "first-start confirmation received"},
		{At: time.Now(), Level: events.LvlWarn, Source: events.SrcSingBox, Msg: "tun cleanup retried"},
	})
	got := m.lastProgressMsg()
	want := "tun cleanup retried"
	if got != want {
		t.Fatalf("lastProgressMsg() = %q, want %q", got, want)
	}
}

func TestLastProgressMsg_SkipsDebugAndEmpty(t *testing.T) {
	m := newModel(3, make(chan events.Command, 4))
	m.appendLogs([]events.LogEntry{
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "starting"},
		{At: time.Now(), Level: events.LvlDebug, Source: events.SrcSingBox, Msg: "debug noise"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: "  "},
	})
	got := m.lastProgressMsg()
	if got != "starting" {
		t.Fatalf("lastProgressMsg() = %q, want %q (debug + blank entries must be skipped)", got, "starting")
	}
}

func TestLastProgressMsg_EmptyLogsReturnsBlank(t *testing.T) {
	m := newModel(3, make(chan events.Command, 4))
	if got := m.lastProgressMsg(); got != "" {
		t.Fatalf("lastProgressMsg() with no logs = %q, want empty string", got)
	}
}

func TestSanitizeProgressMsg_CollapsesAndStrips(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"hello", "hello"},
		{"  hello  world  ", "hello world"},
		{"line1\nline2", "line1 line2"},
		{"tab\there", "tab here"},
		{"ctrl\x01char", "ctrlchar"},
		{"", ""},
		{"\n\t  ", ""},
	}
	for _, c := range cases {
		if got := sanitizeProgressMsg(c.in); got != c.want {
			t.Errorf("sanitizeProgressMsg(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFormatLoaderProgressLine_FitsCard(t *testing.T) {
	long := strings.Repeat("abcd ", 40)
	line := formatLoaderProgressLine(long, 60)
	if line == "" {
		t.Fatal("expected non-empty rendered progress line")
	}
	if !strings.Contains(line, "> ") {
		t.Fatalf("progress line should start with '> ' marker; got %q", line)
	}
	if !strings.Contains(line, "...") {
		t.Fatalf("long progress should be truncated with ellipsis; got %q", line)
	}
}

func TestFormatLoaderProgressLine_EmptyReturnsBlank(t *testing.T) {
	if got := formatLoaderProgressLine("", 60); got != "" {
		t.Fatalf("empty progress should produce empty line; got %q", got)
	}
	if got := formatLoaderProgressLine("\n\t  ", 60); got != "" {
		t.Fatalf("whitespace-only progress should produce empty line; got %q", got)
	}
}

func TestRenderLoaderCard_RendersProgressLine(t *testing.T) {
	out := renderLoaderCard(96, loaderPhaseStartup, "*", "office", "router: rules summary loaded")
	if !strings.Contains(out, "router: rules summary loaded") {
		t.Fatalf("loader card should embed the progress message verbatim; got:\n%s", out)
	}
	if !strings.Contains(out, "> ") {
		t.Fatalf("loader card should prefix progress with '> '; got:\n%s", out)
	}
}

func TestRenderLoaderCard_EmptyProgressSkipsRow(t *testing.T) {
	out := renderLoaderCard(96, loaderPhaseStartup, "*", "office", "")
	if strings.Contains(out, "> ") {
		t.Fatalf("empty progress must not add a row; got:\n%s", out)
	}
}

func TestRenderLoaderCard_EnginesFollowTheSpinner(t *testing.T) {
	out := renderLoaderCard(96, loaderPhaseStartup, "*", "office", "")
	if !strings.Contains(out, "----*--(_)--*----") || !strings.Contains(out, "VPN PILOT") {
		t.Fatalf("plane art should draw the spinner frame as its engines; got:\n%s", out)
	}
}

func TestRenderString_LoaderShowsLatestLogLine(t *testing.T) {
	m := newModel(3, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseStartup
	m.width, m.height = 100, 30
	m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "first-start confirmation received; scanning VPN clients"})
	out := m.renderString()
	if !strings.Contains(out, "first-start confirmation received") {
		t.Fatalf("loader screen should include the latest progress log entry; got:\n%s", out)
	}
}
