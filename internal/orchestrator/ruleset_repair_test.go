package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/sbgen"
)

// The pause doubles while sing-box keeps failing, stays capped, and a quiet
// period starts a new episode; several failures before the rewrite are one.
func TestScheduleRuleSetRepair_BacksOff(t *testing.T) {
	repairs := map[string]*ruleSetRepair{}
	now := time.Now()
	for i, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
		scheduleRuleSetRepair(repairs, "x", now)
		scheduleRuleSetRepair(repairs, "x", now)
		got, ok := nextRuleSetRepair(repairs, now)
		if !ok || got != want*time.Second {
			t.Fatalf("attempt %d waits %s (scheduled=%v), want %ds", i+1, got, ok, want)
		}
		now = now.Add(got)
		repairs["x"].due = time.Time{} // the rewrite ran
	}
	now = now.Add(ruleSetRepairQuiet + time.Second)
	scheduleRuleSetRepair(repairs, "x", now)
	if got, _ := nextRuleSetRepair(repairs, now); got != time.Second {
		t.Fatalf("a new episode waits %s, want 1s", got)
	}
}

func TestRunRuleSetRepairs_TouchesOnlyOurFiles(t *testing.T) {
	o, _, _, _ := fallbackHarness(t, "direct", activator.StateUp)
	tag := sbgen.FailClosedDNSFallbackRuleSetTag("ovpn")
	path := sbgen.FailClosedDNSFallbackRuleSetPath(o.cfg(), "ovpn")
	body := sbgen.FailClosedDNSFallbackRuleSetArmed(o.cfg(), "ovpn")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	repairs := map[string]*ruleSetRepair{}
	scheduleRuleSetRepair(repairs, tag, now)
	scheduleRuleSetRepair(repairs, "someone-elses", now)

	o.runRuleSetRepairs(repairs, now) // not due yet
	if st, _ := os.Stat(path); st.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("rewritten before the pause was over")
	}
	o.runRuleSetRepairs(repairs, now.Add(time.Second))
	st, err := os.Stat(path)
	if err != nil || !st.ModTime().After(old.Add(time.Minute)) {
		t.Fatalf("file not rewritten: %v %v", st, err)
	}
	if got := readFile(t, path); got != string(body) {
		t.Fatalf("content changed: %q", got)
	}
	if _, ok := repairs["someone-elses"]; ok {
		t.Fatal("a tag the pilot does not own is still scheduled")
	}

	// Our own rewrite failing gives sing-box nothing to complain about, so the
	// loop has to schedule the next attempt itself.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	scheduleRuleSetRepair(repairs, tag, now)
	o.runRuleSetRepairs(repairs, now.Add(time.Minute))
	if _, ok := nextRuleSetRepair(repairs, now); !ok {
		t.Fatal("no further attempt after a failed rewrite")
	}
}

// Every rule-set the generator declares for the pilot must map to its file.
func TestRuleSetPathForTag_CoversTheGeneratedRuleSets(t *testing.T) {
	o, _, _, _ := fallbackHarness(t, "via:ovpn", activator.StateUp)
	entries, err := os.ReadDir(filepath.Dir(o.cfg().SingBox.EffectivePath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("harness dir not empty: %v", entries)
	}
	cfg := o.cfg().Clone()
	cfg.SingBox.TUNInterface = "singbox_tun"
	if err := sbgen.Write(cfg, "p", nil, cfg.SingBox.EffectivePath); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(o.cfg().SingBox.EffectivePath), "pilot-*.rules.json"))
	if len(files) < 5 {
		t.Fatalf("generator wrote %d rule-set files, want at least 5: %v", len(files), files)
	}
	for _, f := range files {
		tag := filepath.Base(f[:len(f)-len(".rules.json")])
		if got := ruleSetPathForTag(o.cfg(), tag); filepath.Clean(got) != filepath.Clean(f) {
			t.Errorf("%s -> %q, want %q", tag, got, f)
		}
	}
}

func TestRuleSetRepairLoop_RepairsOnTheSignal(t *testing.T) {
	prev := ruleSetRepairDelay
	ruleSetRepairDelay = 10 * time.Millisecond
	defer func() { ruleSetRepairDelay = prev }()

	o, _, _, _ := fallbackHarness(t, "direct", activator.StateUp)
	o.ruleSetReloadCh = make(chan string, 16)
	path := sbgen.DNSResolverRuleSetPath(o.cfg())
	if err := os.WriteFile(path, sbgen.DynamicBypassRuleSetEmpty, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer o.joinBackgroundWriters()
	defer cancel()
	o.startRuleSetRepairLoop(ctx)
	o.noteRuleSetReloadFailure(sbgen.DNSResolverRuleSetTag)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if st, err := os.Stat(path); err == nil && st.ModTime().After(old.Add(time.Minute)) {
			return
		}
	}
	t.Fatal("the loop did not rewrite the file")
}
