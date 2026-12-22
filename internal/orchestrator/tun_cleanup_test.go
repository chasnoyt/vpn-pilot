package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

func TestIsProcessInitFailure(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"dll-init wrapped", fmt.Errorf("%w: ", errors.New("exit status 0xc0000142")), true},
		{"no-memory", errors.New("exit status 0xc0000017: "), true},
		{"commitment-limit", errors.New("exit status 0xc000012d"), true},
		{"dll-init-logoff", errors.New("exit status 0xc000026b"), true},
		{"normal script error", errors.New("exit status 1: Get-NetAdapter failed"), false},
		{"arbitrary", errors.New("some other error"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProcessInitFailure(tc.err); got != tc.want {
				t.Fatalf("isProcessInitFailure(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// A query child that never started (host out of commit -> STATUS_DLL_INIT_FAILED)
// is a transient host-resource condition: WARN, no "run elevated", no mutation.
func TestCleanupTUN_ProcessInitFailureWarnsNotError(t *testing.T) {
	restoreCleanupSeams(t)
	bus := events.NewBus()
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) {
		return nil, fmt.Errorf("%w: ", errors.New("exit status 0xc0000142"))
	}
	pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
		t.Fatal("remove must not be called when the query could not spawn")
		return pnpRemoveResult{}
	}
	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), bus)
	assertLog(t, bus, events.LvlWarn, "out of memory/commit")
}

func TestCleanupTUN_AbsentAdapterNoops(t *testing.T) {
	restoreCleanupSeams(t)
	var removed bool
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) { return nil, nil }
	ghostWintunQueryFn = func(context.Context, string) ([]ghostWintunDevice, error) { return nil, nil }
	pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
		removed = true
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), events.NewBus())
	if removed {
		t.Fatal("remove called for absent adapter")
	}
}

// B108: when no live NetAdapter matches, an orphaned Wintun device (abrupt
// sing-box death) is matched by the unique configured name (registry
// Connection\Name) and removed.
func TestCleanupTUN_RemovesGhostByNameWhenNoNetAdapter(t *testing.T) {
	restoreCleanupSeams(t)
	var removedID string
	var scans int
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) { return nil, nil }
	ghostWintunQueryFn = func(_ context.Context, name string) ([]ghostWintunDevice, error) {
		if name != "singbox-master-tun" {
			t.Fatalf("ghost query name = %q", name)
		}
		return []ghostWintunDevice{{InstanceID: `SWD\Wintun\{ghost}`, Name: name, Status: "Error"}}, nil
	}
	pnpRemoveDeviceFn = func(_ context.Context, pnpID string) pnpRemoveResult {
		removedID = pnpID
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}
	pnpScanDevicesFn = func(context.Context) error { scans++; return nil }

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), events.NewBus())
	if removedID != `SWD\Wintun\{ghost}` {
		t.Fatalf("removedID = %q, want ghost instance id", removedID)
	}
	if scans != 1 {
		t.Fatalf("scans = %d, want 1", scans)
	}
}

func TestCleanupTUN_NoGhostNoops(t *testing.T) {
	restoreCleanupSeams(t)
	var removed bool
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) { return nil, nil }
	ghostWintunQueryFn = func(context.Context, string) ([]ghostWintunDevice, error) { return nil, nil }
	pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
		removed = true
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), events.NewBus())
	if removed {
		t.Fatal("remove called when no ghost present")
	}
}

// B16 guard: more than one orphaned device with the same name is ambiguous —
// warn, mutate nothing.
func TestCleanupTUN_MultipleGhostsWarnNoMutation(t *testing.T) {
	restoreCleanupSeams(t)
	bus := events.NewBus()
	var removed bool
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) { return nil, nil }
	ghostWintunQueryFn = func(_ context.Context, name string) ([]ghostWintunDevice, error) {
		return []ghostWintunDevice{
			{InstanceID: `SWD\Wintun\{g1}`, Name: name},
			{InstanceID: `SWD\Wintun\{g2}`, Name: name},
		}, nil
	}
	pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
		removed = true
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), bus)
	if removed {
		t.Fatal("remove called for ambiguous ghosts")
	}
	assertLog(t, bus, events.LvlWarn, "orphaned Wintun devices")
}

func TestParseGhostWintun(t *testing.T) {
	if rows, _ := parseGhostWintun([]byte("")); rows != nil {
		t.Fatalf("empty -> %v", rows)
	}
	if rows, _ := parseGhostWintun([]byte("null")); rows != nil {
		t.Fatalf("null -> %v", rows)
	}
	single, err := parseGhostWintun([]byte(`{"InstanceId":"SWD\\Wintun\\{x}","Name":"singbox-master-tun","Status":"Error"}`))
	if err != nil || len(single) != 1 || single[0].InstanceID != `SWD\Wintun\{x}` {
		t.Fatalf("single -> %v, %v", single, err)
	}
	arr, err := parseGhostWintun([]byte(`[{"InstanceId":"SWD\\Wintun\\{a}","Name":"n"},{"InstanceId":"SWD\\Wintun\\{b}","Name":"n"}]`))
	if err != nil || len(arr) != 2 {
		t.Fatalf("array -> %v, %v", arr, err)
	}
}

func TestCleanupTUN_RemovesSingleExactAdapterAndScans(t *testing.T) {
	restoreCleanupSeams(t)
	var removedID string
	var scans int
	netAdapterQueryFn = func(_ context.Context, name string) ([]cleanupAdapter, error) {
		if name != "singbox-master-tun" {
			t.Fatalf("query name = %q", name)
		}
		return []cleanupAdapter{{Name: name, Status: "Disabled", PnPDeviceID: `SWD\Wintun\{abc}`}}, nil
	}
	pnpRemoveDeviceFn = func(_ context.Context, pnpID string) pnpRemoveResult {
		removedID = pnpID
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}
	pnpScanDevicesFn = func(context.Context) error {
		scans++
		return nil
	}

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), events.NewBus())
	if removedID != `SWD\Wintun\{abc}` {
		t.Fatalf("removedID = %q", removedID)
	}
	if scans != 1 {
		t.Fatalf("scans = %d, want 1", scans)
	}
}

func TestCleanupTUN_MultipleExactMatchesWarnAndSkipMutation(t *testing.T) {
	restoreCleanupSeams(t)
	bus := events.NewBus()
	var removed bool
	netAdapterQueryFn = func(_ context.Context, name string) ([]cleanupAdapter, error) {
		return []cleanupAdapter{
			{Name: name, PnPDeviceID: `SWD\Wintun\1`},
			{Name: name, PnPDeviceID: `SWD\Wintun\2`},
		}, nil
	}
	pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
		removed = true
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), bus)
	if removed {
		t.Fatal("remove called for ambiguous adapters")
	}
	assertLog(t, bus, events.LvlWarn, "exact matches")
}

func TestCleanupTUN_MissingPnPIDWarnsAndSkipsMutation(t *testing.T) {
	restoreCleanupSeams(t)
	bus := events.NewBus()
	var removed bool
	netAdapterQueryFn = func(_ context.Context, name string) ([]cleanupAdapter, error) {
		return []cleanupAdapter{{Name: name, Status: "Disabled"}}, nil
	}
	pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
		removed = true
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}

	cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), bus)
	if removed {
		t.Fatal("remove called without PnPDeviceID")
	}
	assertLog(t, bus, events.LvlWarn, "no PnPDeviceID")
}

func TestCleanupTUN_RemoveOutcomeSeverity(t *testing.T) {
	cases := []struct {
		name string
		kind pnpRemoveKind
		want events.Level
		text string
	}{
		{name: "not found is benign", kind: pnpRemoveNotFound, want: events.LvlInfo, text: "already absent"},
		{name: "busy", kind: pnpRemoveBusy, want: events.LvlWarn, text: "may fail to recreate"},
		{name: "access denied", kind: pnpRemoveAccessDenied, want: events.LvlError, text: "access denied"},
		{name: "failed", kind: pnpRemoveCommandFailed, want: events.LvlError, text: "could not remove"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restoreCleanupSeams(t)
			bus := events.NewBus()
			netAdapterQueryFn = func(_ context.Context, name string) ([]cleanupAdapter, error) {
				return []cleanupAdapter{{Name: name, PnPDeviceID: `SWD\Wintun\{abc}`}}, nil
			}
			pnpRemoveDeviceFn = func(context.Context, string) pnpRemoveResult {
				return pnpRemoveResult{Kind: tc.kind, Err: errors.New(tc.name)}
			}

			cleanupTUN(context.Background(), "singbox-master-tun", zerolog.Nop(), bus)
			assertLog(t, bus, tc.want, tc.text)
		})
	}
}

func TestShutdown_CleansSingBoxTUNAfterCleanStop(t *testing.T) {
	restoreCleanupSeams(t)
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			Cleanup:      config.CleanupAuto,
			TUNInterface: "singbox-master-tun",
		},
		Supervisor: config.Supervisor{ShutdownTimeout: time.Second},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	var removedID string
	netAdapterQueryFn = func(_ context.Context, name string) ([]cleanupAdapter, error) {
		return []cleanupAdapter{{Name: name, PnPDeviceID: `SWD\Wintun\{abc}`}}, nil
	}
	pnpRemoveDeviceFn = func(_ context.Context, pnpID string) pnpRemoveResult {
		removedID = pnpID
		return pnpRemoveResult{Kind: pnpRemoveSuccess}
	}

	o.shutdown(nil, newMockActivator("sing-box", nil, nil))
	if removedID != `SWD\Wintun\{abc}` {
		t.Fatalf("post-stop cleanup did not remove adapter, removedID=%q", removedID)
	}
}

func TestShutdown_SkipsSingBoxTUNCleanupAfterStopTimeout(t *testing.T) {
	restoreCleanupSeams(t)
	origPadding := stopTimeoutPadding
	stopTimeoutPadding = 0
	t.Cleanup(func() { stopTimeoutPadding = origPadding })

	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			Cleanup:      config.CleanupAuto,
			TUNInterface: "singbox-master-tun",
		},
		Supervisor: config.Supervisor{ShutdownTimeout: time.Millisecond},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) {
		t.Fatal("cleanup query called after timed-out stop")
		return nil, nil
	}

	o.shutdown(nil, blockingStopActivator{name: "sing-box"})
}

func restoreCleanupSeams(t *testing.T) {
	t.Helper()
	origQuery := netAdapterQueryFn
	origRemove := pnpRemoveDeviceFn
	origScan := pnpScanDevicesFn
	origGhost := ghostWintunQueryFn
	origPresence := tunPresenceFn
	netAdapterQueryFn = queryNetAdaptersExact
	pnpRemoveDeviceFn = removePnPDevice
	pnpScanDevicesFn = scanPnPDevices
	ghostWintunQueryFn = queryGhostWintunByName
	// The cases below drive the full query path; the native pre-check has
	// its own tests and must not read this machine's adapters here.
	tunPresenceFn = func(string) bool { return true }
	t.Cleanup(func() {
		netAdapterQueryFn = origQuery
		pnpRemoveDeviceFn = origRemove
		pnpScanDevicesFn = origScan
		ghostWintunQueryFn = origGhost
		tunPresenceFn = origPresence
	})
}

// Nothing by that name, live or orphaned: neither PowerShell query runs.
func TestCleanupTUN_NativePreCheckSkipsQueriesWhenAbsent(t *testing.T) {
	restoreCleanupSeams(t)
	tunPresenceFn = func(string) bool { return false }
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) {
		t.Fatal("adapter query ran although the pre-check found nothing")
		return nil, nil
	}
	ghostWintunQueryFn = func(context.Context, string) ([]ghostWintunDevice, error) {
		t.Fatal("ghost query ran although the pre-check found nothing")
		return nil, nil
	}
	cleanupTUN(context.Background(), "pilot-test-tun", zerolog.Nop(), nil)
}

// The pre-check never hides a real candidate: present -> the full path runs.
func TestCleanupTUN_NativePreCheckDefersToQueriesWhenPresent(t *testing.T) {
	restoreCleanupSeams(t)
	tunPresenceFn = func(string) bool { return true }
	queried := false
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) {
		queried = true
		return nil, nil
	}
	ghostWintunQueryFn = func(context.Context, string) ([]ghostWintunDevice, error) { return nil, nil }
	cleanupTUN(context.Background(), "pilot-test-tun", zerolog.Nop(), nil)
	if !queried {
		t.Fatal("adapter query skipped although the pre-check reported a candidate")
	}
}

// Live read on this machine: a name nobody uses is absent.
func TestNativeTUNPresence_UnknownNameIsAbsent(t *testing.T) {
	if nativeTUNPresence("pilot-test-tun-that-does-not-exist-7f3a") {
		t.Fatal("pre-check reported a made-up adapter name as present")
	}
}

func assertLog(t *testing.T, bus *events.Bus, level events.Level, contains string) {
	t.Helper()
	for {
		select {
		case entry := <-bus.Logs:
			if entry.Level == level && strings.Contains(entry.Msg, contains) {
				return
			}
		default:
			t.Fatalf("missing %s log containing %q", level, contains)
		}
	}
}

type blockingStopActivator struct {
	name string
}

func (b blockingStopActivator) Name() string             { return b.name }
func (b blockingStopActivator) Observe() activator.State { return activator.StateUp }
func (b blockingStopActivator) Hint() string             { return "" }
func (b blockingStopActivator) Restart()                 {}
func (b blockingStopActivator) Start(context.Context, zerolog.Logger, *events.Bus) (<-chan struct{}, error) {
	return make(chan struct{}), nil
}
func (b blockingStopActivator) Stop(ctx context.Context) error {
	<-ctx.Done()
	return nil
}
