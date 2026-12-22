package activator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/process"
)

// upCLI starts a cli activator whose first two attempts see LinkUp right after
// connect, and returns it Up.
func upCLI(t *testing.T, path string, spec config.ClientSpec) *cliActivator {
	t.Helper()
	first := make(chan process.LinkState, 1)
	second := make(chan process.LinkState, 1)
	first <- process.LinkUp
	second <- process.LinkUp
	installCLIWatchers(t, []<-chan process.LinkState{first, second})
	bus, stop := busWithDrain(t)
	t.Cleanup(stop)

	bin, connectArgs := helperArgs("append", path, "connect")
	spec.RunBy, spec.Type, spec.Port, spec.CLI, spec.ConnectArgs = config.RunByCLI, config.TypeProxy, 1080, bin, connectArgs
	spec.WaitForUp = 2 * time.Second
	act, err := newCLIActivator("corp", spec, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	a := act.(*cliActivator)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = a.Stop(context.Background()) })
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateUp }, "client Up")
	return a
}

// The 2026-11-02 fix as a contract: a supervisor reconnect drops the live
// session with reconnect_args (not the release-only disconnect_args), then
// connects again — and none of it counts as a failure.
func TestCLI_ReconnectDropsTheSessionThenConnects(t *testing.T) {
	path := t.TempDir() + "/calls.txt"
	_, resetArgs := helperArgs("append", path, "reset")
	_, releaseArgs := helperArgs("append", path, "release")
	a := upCLI(t, path, config.ClientSpec{ReconnectArgs: resetArgs, DisconnectArgs: releaseArgs})

	if !a.Reconnect("data plane dead") {
		t.Fatal("Reconnect on an Up client must be accepted")
	}
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, path)) >= 3 }, "reset + second connect")
	if got := strings.Join(readHelperLines(t, path)[:3], ","); got != "connect,reset,connect" {
		t.Fatalf("calls = %q, want connect,reset,connect", got)
	}
	if got := a.policy.window.Count(time.Now()); got != 0 {
		t.Fatalf("a supervisor reconnect is not a failure: rolling window count=%d", got)
	}
}

func TestCLI_ReconnectFallsBackToDisconnectArgs(t *testing.T) {
	path := t.TempDir() + "/calls.txt"
	_, disconnectArgs := helperArgs("append", path, "disconnect")
	a := upCLI(t, path, config.ClientSpec{DisconnectArgs: disconnectArgs})
	if !a.Reconnect("data plane dead") {
		t.Fatal("Reconnect on an Up client must be accepted")
	}
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, path)) >= 3 }, "disconnect + second connect")
	if got := strings.Join(readHelperLines(t, path)[:3], ","); got != "connect,disconnect,connect" {
		t.Fatalf("calls = %q, want connect,disconnect,connect", got)
	}
}

// [n] on an Up client used to re-run connect only, which the Cisco and OpenVPN
// tools answer with "already connected" — a restart that restarted nothing.
func TestCLI_RestartWhileUpDropsTheSessionFirst(t *testing.T) {
	path := t.TempDir() + "/calls.txt"
	_, disconnectArgs := helperArgs("append", path, "disconnect")
	a := upCLI(t, path, config.ClientSpec{DisconnectArgs: disconnectArgs})
	a.Restart()
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, path)) >= 3 }, "disconnect + second connect")
	if got := strings.Join(readHelperLines(t, path)[:3], ","); got != "connect,disconnect,connect" {
		t.Fatalf("calls = %q, want connect,disconnect,connect", got)
	}
}

func TestCLI_ReconnectRefusedWhenNotUp(t *testing.T) {
	bin, args := helperArgs("sleep", "5000")
	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState)})
	act, err := newCLIActivator("corp", config.ClientSpec{
		RunBy: config.RunByCLI, Type: config.TypeProxy, Port: 1080, CLI: bin, ConnectArgs: args, WaitForUp: time.Second,
	}, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	if act.(Reconnecter).Reconnect("x") {
		t.Fatal("a client that is not Up has no session to reconnect")
	}
}
