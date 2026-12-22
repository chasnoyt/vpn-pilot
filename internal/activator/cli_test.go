package activator

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
)

func TestCLIHelperProcess(t *testing.T) {
	idx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			idx = i
			break
		}
	}
	if idx == -1 || idx+1 >= len(os.Args) {
		return
	}

	args := os.Args[idx+1:]
	switch args[0] {
	case "exit0":
		os.Exit(0)
	case "exit1":
		os.Exit(1)
	case "sleep":
		ms, _ := strconv.Atoi(args[1])
		time.Sleep(time.Duration(ms) * time.Millisecond)
		os.Exit(0)
	case "append":
		appendHelperLine(args[1], args[2])
		os.Exit(0)
	case "append-sleep":
		appendHelperLine(args[1], args[2])
		ms, _ := strconv.Atoi(args[3])
		time.Sleep(time.Duration(ms) * time.Millisecond)
		os.Exit(0)
	case "append-say-exit": // file, stdout line, exit code: a client tool under the exit-code contract
		appendHelperLine(args[1], "spawn")
		_, _ = os.Stdout.WriteString(args[2] + "\n")
		code, _ := strconv.Atoi(args[3])
		os.Exit(code)
	default:
		os.Exit(2)
	}
}

func appendHelperLine(path, line string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Exit(3)
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		os.Exit(4)
	}
}

func helperArgs(args ...string) (string, []string) {
	out := []string{"-test.run=^TestCLIHelperProcess$", "--"}
	out = append(out, args...)
	return os.Args[0], out
}

func readHelperLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read helper file: %v", err)
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func installCLIWatchers(t *testing.T, portChs []<-chan process.LinkState) *int {
	t.Helper()
	origPort := watchPortFn
	calls := 0
	watchPortFn = func(ctx context.Context, _ int, _ time.Duration) <-chan process.LinkState {
		idx := calls
		calls++
		if idx < len(portChs) {
			return portChs[idx]
		}
		ch := make(chan process.LinkState)
		go func() {
			<-ctx.Done()
			close(ch)
		}()
		return ch
	}
	t.Cleanup(func() { watchPortFn = origPort })
	return &calls
}

func TestCLI_FactoryRejectsInvalidSpecs(t *testing.T) {
	cases := []struct {
		desc string
		spec config.ClientSpec
	}{
		{"missing cli", config.ClientSpec{RunBy: config.RunByCLI, Type: config.TypeProxy, Port: 1, ConnectArgs: []string{"connect"}}},
		{"missing connect_args", config.ClientSpec{RunBy: config.RunByCLI, Type: config.TypeProxy, Port: 1, CLI: "x"}},
		{"tunnel without adapter", config.ClientSpec{RunBy: config.RunByCLI, Type: config.TypeTunnel, CLI: "x", ConnectArgs: []string{"connect"}}},
		{"proxy without port", config.ClientSpec{RunBy: config.RunByCLI, Type: config.TypeProxy, CLI: "x", ConnectArgs: []string{"connect"}}},
		{"bad type", config.ClientSpec{RunBy: config.RunByCLI, Type: "bad", CLI: "x", ConnectArgs: []string{"connect"}}},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			if _, err := newCLIActivator("x", tc.spec, config.Supervisor{}); err == nil {
				t.Fatal("want error, got nil")
			}
		})
	}
}

func TestCLI_StartReturnsImmediately(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	bin, args := helperArgs("sleep", "5000")
	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState)})
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Start blocked for %s", elapsed)
	}
	_ = a.Stop(context.Background())
}

func TestCLI_ConnectThenWatcherUp(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	ch := make(chan process.LinkState, 1)
	ch <- process.LinkUp
	installCLIWatchers(t, []<-chan process.LinkState{ch})
	bin, args := helperArgs("exit0")

	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateUp }, "StateUp")
	if got := a.Hint(); got != "" {
		t.Errorf("Hint while up = %q, want empty", got)
	}
	_ = a.Stop(context.Background())
}

func TestCLI_ConnectFailureTripsFrozen(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState)})
	bin, args := helperArgs("exit1")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   50 * time.Millisecond,
	}, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// MaxRestarts 1: the first counted failure freezes it at once (failure policy).
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateFrozen }, "StateFrozen")
	_ = a.Stop(context.Background())
}

func TestCLI_ConnectSuccessButNoLinkUpCountsFailure(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState)})
	bin, args := helperArgs("exit0")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   50 * time.Millisecond,
	}, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// MaxRestarts 1: the first counted failure freezes it at once (failure policy).
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateFrozen }, "StateFrozen")
	_ = a.Stop(context.Background())
}

func TestCLI_LinkDownReconnects(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	path := t.TempDir() + "/calls.txt"
	ch1 := make(chan process.LinkState, 2)
	ch2 := make(chan process.LinkState)
	ch1 <- process.LinkUp
	installCLIWatchers(t, []<-chan process.LinkState{ch1, ch2})
	bin, args := helperArgs("append", path, "connect")

	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateUp }, "StateUp")
	ch1 <- process.LinkDown
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateDegraded }, "StateDegraded")
	a.Restart()
	waitFor(t, 3*time.Second, func() bool { return len(readHelperLines(t, path)) >= 2 }, "second connect call")
	_ = a.Stop(context.Background())
}

func TestCLI_RestartSkipsWindowBump(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	installCLIWatchers(t, nil)
	act, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         "fake-cli",
		ConnectArgs: []string{"connect"},
	}, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	a := act.(*cliActivator)
	attempts := make(chan struct{})
	a.runConnect = func(ctx context.Context, _ string, _ []string, _ time.Duration, _ zerolog.Logger, _ *events.Bus, _ string) (cliResult, error) {
		select {
		case attempts <- struct{}{}:
			<-ctx.Done()
		case <-ctx.Done():
		}
		return cliResult{}, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		cancel()
		<-a.done
	}()
	awaitAttempt := func(name string) {
		t.Helper()
		select {
		case <-attempts:
		case <-ctx.Done():
			t.Fatalf("waiting for %s connect attempt: %v", name, ctx.Err())
		}
	}
	awaitAttempt("first")
	a.Restart()
	awaitAttempt("second")
	cancel()
	<-a.done
	if got := a.policy.window.Count(time.Now()); got != 0 {
		t.Fatalf("manual restart bumped rolling window: count=%d", got)
	}
}

func TestCLI_StopRunsDisconnectBestEffort(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	path := t.TempDir() + "/calls.txt"
	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState)})
	bin, connectArgs := helperArgs("append", path, "connect")
	_, disconnectArgs := helperArgs("append", path, "disconnect")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:          config.RunByCLI,
		Type:           config.TypeProxy,
		Port:           1080,
		CLI:            bin,
		ConnectArgs:    connectArgs,
		DisconnectArgs: disconnectArgs,
		WaitForUp:      time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return len(readHelperLines(t, path)) >= 1 }, "connect call")
	if err := a.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	lines := readHelperLines(t, path)
	if got := strings.Join(lines, ","); got != "connect,disconnect" {
		t.Fatalf("calls = %q, want connect,disconnect", got)
	}
}

func TestCLI_StopWithoutDisconnectArgsIsNoop(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	path := t.TempDir() + "/calls.txt"
	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState)})
	bin, args := helperArgs("append", path, "connect")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return len(readHelperLines(t, path)) >= 1 }, "connect call")
	if err := a.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if got := strings.Join(readHelperLines(t, path), ","); got != "connect" {
		t.Fatalf("calls = %q, want connect", got)
	}
}

func TestCLI_TunnelUsesAdapterWatcherChoice(t *testing.T) {
	origUp, origPresent := watchAdapterUpFn, watchAdapterFn
	defer func() { watchAdapterUpFn, watchAdapterFn = origUp, origPresent }()

	var upCalls, presentCalls int
	stub := func(target *int) func(context.Context, string, time.Duration) <-chan process.LinkState {
		return func(ctx context.Context, _ string, _ time.Duration) <-chan process.LinkState {
			*target++
			ch := make(chan process.LinkState)
			go func() { <-ctx.Done(); close(ch) }()
			return ch
		}
	}
	watchAdapterUpFn = stub(&upCalls)
	watchAdapterFn = stub(&presentCalls)

	bin, args := helperArgs("sleep", "5000")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:          config.RunByCLI,
		Type:           config.TypeTunnel,
		Adapter:        "nic",
		AdapterWatcher: true,
		CLI:            bin,
		ConnectArgs:    args,
		WaitForUp:      time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	bus, stop := busWithDrain(t)
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, time.Second, func() bool { return upCalls == 1 }, "WatchAdapterUp call")
	_ = a.Stop(context.Background())
	if upCalls != 1 || presentCalls != 0 {
		t.Fatalf("adapter_watcher=true: up=%d present=%d, want 1/0", upCalls, presentCalls)
	}
}

func TestCLI_ProxyUsesPortWatcher(t *testing.T) {
	ch := make(chan process.LinkState)
	calls := installCLIWatchers(t, []<-chan process.LinkState{ch})
	bin, args := helperArgs("sleep", "5000")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	bus, stop := busWithDrain(t)
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, time.Second, func() bool { return *calls == 1 }, "WatchPort call")
	_ = a.Stop(context.Background())
}

func TestCLI_FactoryRegistered(t *testing.T) {
	if _, ok := Factories[config.RunByCLI]; !ok {
		t.Fatal("cli mode not registered in Factories")
	}
}
