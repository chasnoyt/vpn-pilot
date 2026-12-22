package main

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/events"
)

func TestAbandonFinding_RaiseThenClearWhenNoneLeft(t *testing.T) {
	raise := boundedexec.Event{
		Path: `C:\Program Files\PowerShell\7\pwsh.exe`, PID: 33612,
		Err: &boundedexec.AbandonedError{PID: 33612, Waited: 7 * time.Second},
	}
	f, ok := abandonFinding(raise, 1)
	if !ok || f.Level != events.SevError || f.Field != abandonAlertField {
		t.Fatalf("raise = %+v ok=%v", f, ok)
	}
	if !strings.Contains(f.Message, "pwsh.exe (pid 33612)") || !strings.Contains(f.Message, "7s") {
		t.Errorf("message lacks the process facts: %q", f.Message)
	}
	if !strings.HasPrefix(f.Suggestion, "Reboot Windows") {
		t.Errorf("suggestion is not verb-led: %q", f.Suggestion)
	}

	exit := boundedexec.Event{Path: raise.Path, PID: 33612, Exited: true, After: time.Hour}
	if _, ok := abandonFinding(exit, 1); ok {
		t.Fatal("cleared while another abandoned process is still held")
	}
	f, ok = abandonFinding(exit, 0)
	if !ok || f.Level != events.SevInfo || f.Field != abandonAlertField || f.Client != "" {
		t.Fatalf("clear = %+v ok=%v", f, ok)
	}
}

func TestAbandonFinding_CountsOutstanding(t *testing.T) {
	f, _ := abandonFinding(boundedexec.Event{Path: "pwsh.exe", PID: 1}, 3)
	if !strings.Contains(f.Message, "3 such processes") {
		t.Errorf("message = %q", f.Message)
	}
}
