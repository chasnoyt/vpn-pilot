package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/wintunguard"
)

// psStub routes PowerShell commands to canned responses and records calls.
type psStub struct {
	t        *testing.T
	statuses map[string]string // adapter name -> status; missing = not visible
	calls    []string
}

func (s *psStub) fn(_ context.Context, cmd string) (string, error) {
	s.calls = append(s.calls, cmd)
	switch {
	case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, ").Status"):
		for name, status := range s.statuses {
			if strings.Contains(cmd, "'"+name+"'") {
				return status + "\r\n", nil
			}
		}
		return "", errors.New("adapter not found")
	case strings.Contains(cmd, "Enable-NetAdapter"):
		return "done", nil
	case strings.Contains(cmd, "Remove-NetRoute"):
		return "done", nil
	case strings.Contains(cmd, "pnputil /restart-device"):
		return "done", nil
	}
	s.t.Fatalf("unexpected PS call: %q", cmd)
	return "", nil
}

func (s *psStub) countContains(sub string) int {
	n := 0
	for _, c := range s.calls {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func newRecoverer(t *testing.T, stub *psStub, opts Options) *Recoverer {
	t.Helper()
	r := New(func(level, msg string) { t.Logf("[%s] %s", level, msg) }, opts)
	r.psFn = stub.fn
	r.pidsFn = func(context.Context, string) ([]int, error) { return nil, nil }
	return r
}

func TestRunRefusesWhenWatchdogLookupFails(t *testing.T) {
	stub := &psStub{t: t, statuses: map[string]string{"adapter": "Disconnected"}}
	r := newRecoverer(t, stub, Options{TUNIface: "adapter"})
	r.pidsFn = func(context.Context, string) ([]int, error) { return nil, errors.New("snapshot failed") }
	if _, err := r.Run(t.Context()); err == nil || len(stub.calls) != 0 {
		t.Fatalf("failed watchdog lookup allowed %d recovery commands", len(stub.calls))
	}
}

func TestRunRefusesWhileWatchdogAlive(t *testing.T) {
	stub := &psStub{t: t}
	r := newRecoverer(t, stub, Options{})
	r.pidsFn = func(context.Context, string) ([]int, error) { return []int{4242}, nil }

	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("expected refusal while watchdog is alive")
	}
	if len(stub.calls) != 0 {
		t.Fatalf("no PS calls expected, got %v", stub.calls)
	}
}

func TestJournalSweepEnablesAndConverges(t *testing.T) {
	jpath := filepath.Join(t.TempDir(), "journal.jsonl")
	j := journal.New(jpath)
	if err := j.Append(journal.OpAdapterDisable, "Karing TUN Network Adapter", nil); err != nil {
		t.Fatal(err)
	}
	stub := &psStub{t: t, statuses: map[string]string{"Karing TUN Network Adapter": "Disabled"}}
	r := newRecoverer(t, stub, Options{JournalPath: jpath})

	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Enable-NetAdapter") != 1 {
		t.Fatalf("want 1 enable, calls: %v", stub.calls)
	}
	if len(rep.Actions) != 1 || !rep.Actions[0].Done {
		t.Fatalf("report: %+v", rep.Actions)
	}
	left, err := journal.ReadUnmatched(jpath)
	if err != nil || len(left) != 0 {
		t.Fatalf("journal must converge, left=%+v err=%v", left, err)
	}

	// Idempotency: a second run does nothing.
	stub.calls = nil
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Enable-NetAdapter") != 0 {
		t.Fatalf("second run must be a no-op, calls: %v", stub.calls)
	}
}

func TestJournalSweepSkipsEnableWhenAlreadyUp(t *testing.T) {
	jpath := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := journal.New(jpath).Append(journal.OpAdapterDisable, "v2rayN TUN", nil); err != nil {
		t.Fatal(err)
	}
	stub := &psStub{t: t, statuses: map[string]string{"v2rayN TUN": "Up"}}
	r := newRecoverer(t, stub, Options{JournalPath: jpath})

	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Enable-NetAdapter") != 0 {
		t.Fatalf("must not enable an Up adapter, calls: %v", stub.calls)
	}
	if len(rep.Actions) != 1 || !rep.Actions[0].Done {
		t.Fatalf("already-Up must count as resolved: %+v", rep.Actions)
	}
	if left, _ := journal.ReadUnmatched(jpath); len(left) != 0 {
		t.Fatalf("journal must converge, left=%+v", left)
	}
}

func TestSweepPreservesUnresolvedRecords(t *testing.T) {
	for _, tc := range []struct {
		name   string
		dryRun bool
		status string
	}{
		{"preview-up", true, "Up"},
		{"lookup-failed", false, ""},
		{"enable-failed", false, "Disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			opts := Options{JournalPath: filepath.Join(dir, "journal.jsonl"), LockPath: filepath.Join(dir, "lock"), DryRun: tc.dryRun}
			if err := journal.New(opts.JournalPath).Append(journal.OpAdapterDisable, "adapter", nil); err != nil {
				t.Fatal(err)
			}
			lock, _ := json.Marshal(wintunguard.LockInfo{Schema: 1, AdapterName: "adapter"})
			if err := os.WriteFile(opts.LockPath, lock, 0o600); err != nil {
				t.Fatal(err)
			}
			r := newRecoverer(t, &psStub{t: t}, opts)
			r.psFn = func(_ context.Context, cmd string) (string, error) {
				if tc.status != "" && strings.Contains(cmd, "Get-NetAdapter") {
					return tc.status, nil
				}
				return "", errors.New("command failed")
			}
			rep, err := r.Run(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if left, err := journal.ReadUnmatched(opts.JournalPath); err != nil || len(left) != 1 {
				t.Error("sweep consumed the pending journal record")
			}
			if _, err := os.Stat(opts.LockPath); err != nil {
				t.Error("sweep removed the recovery lock")
			}
			for _, action := range rep.Actions {
				if action.Done {
					t.Errorf("unexpected completion: %s", action.Kind)
				}
			}
		})
	}
}

func TestDryRunMutatesNothing(t *testing.T) {
	dir := t.TempDir()
	jpath := filepath.Join(dir, "journal.jsonl")
	if err := journal.New(jpath).Append(journal.OpAdapterDisable, "Karing TUN Network Adapter", nil); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, ".karing-tun-guard.lock")
	lock, _ := json.Marshal(wintunguard.LockInfo{Schema: 1, WatchdogPID: 999999, AdapterNames: []string{"Karing TUN Network Adapter"}})
	if err := os.WriteFile(lockPath, lock, 0o644); err != nil {
		t.Fatal(err)
	}
	stub := &psStub{t: t, statuses: map[string]string{
		"Karing TUN Network Adapter": "Disabled",
		"sb-tun":                     "Disconnected",
	}}
	r := newRecoverer(t, stub, Options{JournalPath: jpath, LockPath: lockPath, TUNIface: "sb-tun", DryRun: true})

	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, mut := range []string{"Enable-NetAdapter", "Remove-NetRoute", "pnputil"} {
		if stub.countContains(mut) != 0 {
			t.Fatalf("dry-run ran mutation %s: %v", mut, stub.calls)
		}
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("dry-run must keep the lock: %v", err)
	}
	if left, _ := journal.ReadUnmatched(jpath); len(left) != 1 {
		t.Fatalf("dry-run must keep the journal, left=%+v", left)
	}
	for _, a := range rep.Actions {
		if a.Done {
			t.Fatalf("dry-run action marked Done: %+v", a)
		}
	}
}

func TestStaleLockSweep(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".karing-tun-guard.lock")
	lock, _ := json.Marshal(wintunguard.LockInfo{Schema: 1, WatchdogPID: 999999, AdapterNames: []string{"Karing TUN Network Adapter"}})
	if err := os.WriteFile(lockPath, lock, 0o644); err != nil {
		t.Fatal(err)
	}
	stub := &psStub{t: t, statuses: map[string]string{"Karing TUN Network Adapter": "Disabled"}}
	r := newRecoverer(t, stub, Options{LockPath: lockPath})

	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Enable-NetAdapter") != 1 {
		t.Fatalf("want 1 enable from lock sweep, calls: %v", stub.calls)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("stale lock must be removed, stat err=%v", err)
	}
}

func TestStaleLockLegacySingleAdapterForm(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "lock")
	lock, _ := json.Marshal(wintunguard.LockInfo{Schema: 1, AdapterName: "Karing TUN Network Adapter"})
	if err := os.WriteFile(lockPath, lock, 0o644); err != nil {
		t.Fatal(err)
	}
	stub := &psStub{t: t, statuses: map[string]string{"Karing TUN Network Adapter": "Disabled"}}
	r := newRecoverer(t, stub, Options{LockPath: lockPath})

	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Enable-NetAdapter") != 1 {
		t.Fatalf("legacy adapter_name form must be honored, calls: %v", stub.calls)
	}
}

func TestStaleTUNSweepDisconnected(t *testing.T) {
	stub := &psStub{t: t, statuses: map[string]string{"sb-tun": "Disconnected"}}
	r := newRecoverer(t, stub, Options{TUNIface: "sb-tun"})

	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Remove-NetRoute") != 1 || stub.countContains("pnputil /restart-device") != 1 {
		t.Fatalf("want route removal + device restart, calls: %v", stub.calls)
	}
	if len(rep.Actions) != 2 {
		t.Fatalf("report: %+v", rep.Actions)
	}
}

func TestStaleTUNSweepLeavesUpAdapterAlone(t *testing.T) {
	stub := &psStub{t: t, statuses: map[string]string{"sb-tun": "Up"}}
	r := newRecoverer(t, stub, Options{TUNIface: "sb-tun"})

	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stub.countContains("Remove-NetRoute") != 0 || stub.countContains("pnputil") != 0 {
		t.Fatalf("Up TUN must not be touched, calls: %v", stub.calls)
	}
	if len(rep.Actions) != 0 {
		t.Fatalf("report: %+v", rep.Actions)
	}
}

func TestStaleTUNNeedsAVisibleAdapter(t *testing.T) {
	for _, status := range []string{"", "Absent"} {
		stub := &psStub{t: t, statuses: map[string]string{"adapter": status}}
		r := newRecoverer(t, stub, Options{TUNIface: "adapter"})
		rep, err := r.Run(t.Context())
		if err != nil || len(rep.Actions) != 0 || len(stub.calls) != 1 {
			t.Errorf("status %q triggered %d actions, err=%v", status, len(rep.Actions), err)
		}
	}
}

func TestStaleTUNSweepAbsentAdapterNoop(t *testing.T) {
	stub := &psStub{t: t, statuses: map[string]string{}}
	r := newRecoverer(t, stub, Options{TUNIface: "sb-tun"})

	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Actions) != 0 {
		t.Fatalf("absent adapter must be a no-op: %+v", rep.Actions)
	}
}
