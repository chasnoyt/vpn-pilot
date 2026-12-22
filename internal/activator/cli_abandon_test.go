package activator

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/config"
)

// stubUnkillable makes every command look like the 2026-11-12 Cisco helper:
// killed at its timeout, yet Wait never reports an exit.
func stubUnkillable(t *testing.T) {
	t.Helper()
	release := make(chan struct{})
	restore := boundedexec.StubForTest(boundedexec.NeverExits(release), 50*time.Millisecond)
	prevGrace := cliOutputGrace
	cliOutputGrace = 50 * time.Millisecond
	t.Cleanup(func() {
		close(release)
		restore()
		cliOutputGrace = prevGrace
	})
}

func TestRunCLI_UnkillableHelperReturnsAbandoned(t *testing.T) {
	stubUnkillable(t)
	bin, args := helperArgs("sleep", "10000")

	start := time.Now()
	_, err := runCLI(context.Background(), bin, args, 100*time.Millisecond, zerolog.Nop(), nil, "cli")
	elapsed := time.Since(start)

	var ab *boundedexec.AbandonedError
	if !errors.As(err, &ab) {
		t.Fatalf("err = %v, want *boundedexec.AbandonedError", err)
	}
	if !strings.Contains(err.Error(), "timed out after 100ms") || !strings.Contains(err.Error(), "abandoned") {
		t.Errorf("err text = %q, want timeout + abandoned", err)
	}
	if got := classifyCLIExit(err); got != failTransient {
		t.Errorf("class = %v, want failTransient", got)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("runCLI returned after %s — it still waits on the process", elapsed)
	}
}

// Before the fix the activator loop stopped in the first attempt forever; now
// the abandoned attempt is an ordinary failure and the loop tries again.
func TestCLI_UnkillableConnectDoesNotWedgeLoop(t *testing.T) {
	stubUnkillable(t)
	prevTimeout := cliConnectTimeout
	// Long enough for the helper (the test binary) to start and log its call
	// under a loaded full-suite run; the kill comes after that.
	cliConnectTimeout = 2 * time.Second
	t.Cleanup(func() { cliConnectTimeout = prevTimeout })

	bus, stop := busWithDrain(t)
	defer stop()
	path := t.TempDir() + "/calls.txt"
	installCLIWatchers(t, nil)
	bin, args := helperArgs("append-sleep", path, "connect", "10000")

	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   time.Second,
	}, config.Supervisor{MaxRestarts: 5, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 20*time.Second, func() bool { return len(readHelperLines(t, path)) >= 2 }, "second connect attempt")
	if s := a.Observe(); s == StateUp {
		t.Fatalf("state = %v, want not Up", s)
	}
	_ = a.Stop(context.Background())
}
