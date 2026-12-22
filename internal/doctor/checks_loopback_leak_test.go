package doctor

import (
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/leakwatch"
)

func leakCfg() *config.Config {
	cfg := &config.Config{Clients: map[string]config.ClientSpec{
		"karing": {Type: config.TypeProxy, Port: 3066, SiblingPorts: []int{3167}},
	}}
	cfg.SingBox.Overrides.ExtraInbounds = []map[string]any{
		{"type": "mixed", "listen_port": 3067, "tag": "legacy-proxy-in"},
	}
	return cfg
}

func TestCheckLoopbackLeak_SkippedWithoutSampler(t *testing.T) {
	if got := checkLoopbackLeak(leakCfg(), System{}); got != nil {
		t.Fatalf("findings = %+v, want none when the System seam provides no sampler", got)
	}
}

func TestCheckLoopbackLeak_UnreadableTableSaysNothing(t *testing.T) {
	sys := System{LeakReport: func(*config.Config, []leakwatch.Door, []leakwatch.Seat) (leakwatch.Report, bool) {
		return leakwatch.Report{}, false
	}}
	if got := checkLoopbackLeak(leakCfg(), sys); got != nil {
		t.Fatalf("findings = %+v, want none: a failed sample is not evidence of a clean machine", got)
	}
}

func TestCheckLoopbackLeak_CleanMachineIsSilent(t *testing.T) {
	sys := System{LeakReport: func(*config.Config, []leakwatch.Door, []leakwatch.Seat) (leakwatch.Report, bool) {
		return leakwatch.Report{
			Sampled: true,
			Seats:   []leakwatch.SeatState{{Seat: leakwatch.Seat{Port: 3067}, Held: true, Ours: true}},
		}, true
	}}
	if got := checkLoopbackLeak(leakCfg(), sys); got != nil {
		t.Fatalf("findings = %+v, want none", got)
	}
}

func TestCheckLoopbackLeak_ReportsIntruderAsWarnNeverError(t *testing.T) {
	sys := System{LeakReport: func(*config.Config, []leakwatch.Door, []leakwatch.Seat) (leakwatch.Report, bool) {
		return leakwatch.Report{
			Sampled: true,
			Intruders: []leakwatch.Intruder{{
				Door:    leakwatch.Door{Port: 3167, Client: "karing"},
				PID:     300,
				Process: "chrome.exe",
				Conns:   4,
			}},
			// A seat held by a stranger is SevError inside leakwatch; doctor must
			// still land on WARN, because LevelError aborts pre-flight and a leak
			// is never a reason to leave the machine without routing at all.
			Seats: []leakwatch.SeatState{{
				Seat: leakwatch.Seat{Port: 3067, Tag: "legacy-proxy-in"}, Held: true, PID: 200, Process: "karingService.exe",
			}},
		}, true
	}}

	got := checkLoopbackLeak(leakCfg(), sys)
	if len(got) != 2 {
		t.Fatalf("findings = %+v, want one per intruder and per unowned seat", got)
	}
	for _, f := range got {
		if f.Level != LevelWarn {
			t.Errorf("finding %q level = %v, want LevelWarn (ERROR would abort pre-flight)", f.Field, f.Level)
		}
		if f.Message == "" || f.Suggestion == "" {
			t.Errorf("finding %q must carry both a fact and an action: %+v", f.Field, f)
		}
	}
	if got[0].Client != "karing" {
		t.Errorf("intruder finding client = %q, want the underlay that owns the door", got[0].Client)
	}
}

func TestCheckLoopbackLeak_NoDoorsNoSeatsSkips(t *testing.T) {
	called := false
	sys := System{LeakReport: func(*config.Config, []leakwatch.Door, []leakwatch.Seat) (leakwatch.Report, bool) {
		called = true
		return leakwatch.Report{Sampled: true}, true
	}}
	if got := checkLoopbackLeak(&config.Config{}, sys); got != nil {
		t.Fatalf("findings = %+v, want none", got)
	}
	if called {
		t.Error("sampler ran with nothing to watch; the check must return before sampling")
	}
}
