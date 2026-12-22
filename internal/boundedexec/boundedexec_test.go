package boundedexec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBoundedHelperProcess(t *testing.T) {
	idx := -1
	for i, a := range os.Args {
		if a == "--" {
			idx = i
			break
		}
	}
	if idx == -1 || idx+1 >= len(os.Args) {
		return
	}
	args := os.Args[idx+1:]
	switch args[0] {
	case "say":
		_, _ = os.Stdout.WriteString(args[1] + "\n")
		_, _ = os.Stderr.WriteString("err:" + args[1] + "\n")
		code, _ := strconv.Atoi(args[2])
		os.Exit(code)
	case "sleep":
		ms, _ := strconv.Atoi(args[1])
		time.Sleep(time.Duration(ms) * time.Millisecond)
		os.Exit(0)
	}
	os.Exit(2)
}

func helper(ctx context.Context, args ...string) *exec.Cmd {
	full := append([]string{"-test.run=^TestBoundedHelperProcess$", "--"}, args...)
	if ctx == nil {
		return exec.Command(os.Args[0], full...)
	}
	return exec.CommandContext(ctx, os.Args[0], full...)
}

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) hook(e Event) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) snapshot() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

func TestCombinedOutput_NormalExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := CombinedOutput(ctx, helper(ctx, "say", "hello", "0"))
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if s := string(out); !strings.Contains(s, "hello") || !strings.Contains(s, "err:hello") {
		t.Fatalf("output = %q", s)
	}
}

func TestOutput_ExitErrorCarriesStderr(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := Output(ctx, helper(ctx, "say", "x", "3"))
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Fatalf("err = %v, want exit 3", err)
	}
	if !strings.Contains(string(out), "x") || strings.Contains(string(out), "err:") {
		t.Fatalf("stdout = %q", out)
	}
	if !strings.Contains(string(ee.Stderr), "err:x") {
		t.Fatalf("ExitError.Stderr = %q", ee.Stderr)
	}
}

func TestRun_TimeoutKillsNormally(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Run(ctx, helper(ctx, "sleep", "10000"))
	if err == nil {
		t.Fatal("want an error from the killed process")
	}
	var ab *AbandonedError
	if errors.As(err, &ab) {
		t.Fatalf("a killable process was abandoned: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Run took %s", d)
	}
}

func TestRun_WithoutCommandContextIsKilledOnCtxEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Run(ctx, helper(nil, "sleep", "10000"))
	if err == nil {
		t.Fatal("want an error from the killed process")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Run took %s — the plain exec.Command child was not killed", d)
	}
}

// The 2026-11-12 shape: the kill does not end the process, Wait never returns.
func TestRun_UnkillableProcessIsAbandoned(t *testing.T) {
	release := make(chan struct{})
	restore := StubForTest(NeverExits(release), 100*time.Millisecond)
	defer restore()
	rec := &recorder{}
	SetAbandonHook(rec.hook)
	defer SetAbandonHook(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	cmd := helper(ctx, "sleep", "10000")
	cmd.WaitDelay = 100 * time.Millisecond
	start := time.Now()
	err := Run(ctx, cmd)
	elapsed := time.Since(start)

	var ab *AbandonedError
	if !errors.As(err, &ab) {
		t.Fatalf("err = %v, want *AbandonedError", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("abandon error does not unwrap to the ctx cause: %v", err)
	}
	if ab.PID == 0 || !strings.Contains(err.Error(), "abandoned") {
		t.Errorf("abandon error lacks pid/wording: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Run returned after %s, want ~300ms", elapsed)
	}
	if got := Abandoned(); got != 1 {
		t.Errorf("Abandoned() = %d, want 1", got)
	}
	ev := rec.snapshot()
	if len(ev) != 1 || ev[0].Exited || ev[0].PID != ab.PID || ev[0].Err == nil {
		t.Fatalf("hook events = %+v, want one abandon event", ev)
	}

	close(release) // the process finally goes
	deadline := time.Now().Add(3 * time.Second)
	for Abandoned() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := Abandoned(); got != 0 {
		t.Fatalf("Abandoned() = %d after release, want 0", got)
	}
	ev = rec.snapshot()
	if len(ev) != 2 || !ev[1].Exited || ev[1].PID != ab.PID {
		t.Fatalf("hook events = %+v, want a late-exit event", ev)
	}
}

func TestCombinedOutput_RefusesPresetStreams(t *testing.T) {
	cmd := helper(context.Background(), "say", "x", "0")
	cmd.Stdout = os.Stdout
	if _, err := CombinedOutput(context.Background(), cmd); err == nil {
		t.Fatal("want an error for a preset Stdout")
	}
}
