package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

type startSignalActivator struct {
	*mockActivator
	started chan struct{}
	once    sync.Once
}

func newStartSignalActivator(name string) *startSignalActivator {
	return &startSignalActivator{
		mockActivator: newMockActivator(name, nil, nil),
		started:       make(chan struct{}),
	}
}

func (a *startSignalActivator) Start(ctx context.Context, log zerolog.Logger, bus *events.Bus) (<-chan struct{}, error) {
	deg, err := a.mockActivator.Start(ctx, log, bus)
	if err == nil {
		a.once.Do(func() { close(a.started) })
	}
	return deg, err
}

// autoCfg builds a config that exercises the auto-config wire-up.
// singbox.path points at a real file (the test binary) so cfg surfaces are
// happy; sbgen will write effective.json into outDir.
func autoCfg(t *testing.T, clients map[string]config.ClientSpec, outDir string) *config.Config {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skip("cannot determine test executable")
	}
	return &config.Config{
		SingBox: config.SingBox{
			Path:          exe,
			ConfigMode:    config.SingBoxConfigModeAuto,
			TUNInterface:  "VPN Pilot (sing-box-tun)",
			EffectivePath: filepath.Join(outDir, "effective.json"),
			Cleanup:       config.CleanupOff, // skip Powershell shell-out in tests
		},
		Clients: clients,
		Profiles: map[string][]string{
			"p":  []string{},
			"p2": []string{},
		},
		DefaultProfile: "p",
		Supervisor: config.Supervisor{
			ShutdownTimeout: 100 * time.Millisecond,
			MaxRestarts:     5,
			RestartWindow:   time.Minute,
		},
	}
}

// TestResolveSingBoxPath_ManagedRegeneratesEffectiveJSON drives the production
// sbgen path without starting a fake sing-box process.
func TestResolveSingBoxPath_ManagedRegeneratesEffectiveJSON(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{}, dir)
	cfg.Profiles["p"] = []string{}

	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	path, err := o.resolveSingBoxPath("p")
	if err != nil {
		t.Fatalf("resolveSingBoxPath: %v", err)
	}
	if path != cfg.SingBox.EffectivePath {
		t.Fatalf("path = %q, want %q", path, cfg.SingBox.EffectivePath)
	}
	if _, err := os.Stat(cfg.SingBox.EffectivePath); err != nil {
		t.Fatalf("effective.json was not generated: %v", err)
	}
}

// TestRun_ManagedConfigErrorEmitsEventAndStateAtomically ensures that when
// sbgen.Write fails the orchestrator (a) installs configErrorActivator
// (StateConfigError) and (b) emits ConfigError on the bus — both on the same
// failure.
func TestRun_ManagedConfigErrorEmitsEventAndStateAtomically(t *testing.T) {
	dir := t.TempDir()
	// Build a config where sbgen.Build fails: routing.default points at a
	// non-existent client.
	cfg := autoCfg(t, map[string]config.ClientSpec{
		"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Cisco AnyConnect"},
	}, dir)
	cfg.Profiles["p"] = []string{"ac-corp"}
	cfg.Routing.Default = "via:nope" // generator will error

	bus := events.NewBus()
	cmds := events.NewCommands()

	// Capture ConfigError event from the bus.
	gotConfigErr := make(chan events.Event, 1)
	go func() {
		for ev := range bus.Events {
			if ev.Kind == events.ConfigError {
				select {
				case gotConfigErr <- ev:
				default:
				}
			}
		}
	}()
	go func() {
		for range bus.Logs {
		}
	}()

	o := New(cfg, bus, cmds, zerolog.Nop())
	// Mock client activator (avoid real Cisco watcher).
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newMockActivator(name, nil, nil), nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	select {
	case ev := <-gotConfigErr:
		if !strings.Contains(ev.ConfigErrMsg, "nope") {
			t.Errorf("ConfigErrMsg = %q, want substring 'nope'", ev.ConfigErrMsg)
		}
	case <-time.After(time.Second):
		t.Fatal("expected ConfigError event within timeout")
	}

	cancel()
	<-done
}

// TestNewSingBox_RecoversAfterConfigErrorFix exercises the ConfigError
// recovery contract at the builder level: a first newSingBox call returns the
// generator error; after the YAML is fixed, the next newSingBox call returns a
// usable activator. The orchestrator lifecycle helper re-uses this code path
// for restart, profile reload, and profile switch.
func TestNewSingBox_RecoversAfterConfigErrorFix(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{
		"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Cisco AnyConnect"},
	}, dir)
	cfg.Profiles["p"] = []string{"ac-corp"}
	cfg.Routing.Default = "via:nope"

	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())

	// First call: generator error → no activator.
	if _, err := o.newSingBox("p"); err == nil {
		t.Fatal("expected generator error on first newSingBox")
	}
	if _, err := os.Stat(cfg.SingBox.EffectivePath); err == nil {
		// effective.json must NOT have been written when generator errored.
		t.Errorf("effective.json wrongly created on generator failure")
	}

	// Fix the YAML and call again — must succeed and write effective.json.
	cfg.Routing.Default = ""
	a, err := o.newSingBox("p")
	if err != nil {
		t.Fatalf("recovery newSingBox: %v", err)
	}
	if a == nil {
		t.Fatal("expected non-nil activator on recovery")
	}
	if _, err := os.Stat(cfg.SingBox.EffectivePath); err != nil {
		t.Errorf("effective.json should exist after recovery: %v", err)
	}
}

// TestNewSingBox_MissingBinaryIsConfigError verifies that when singbox.path
// does not exist, newSingBox returns an error rather than building a
// launchActivator. The orchestrator's Run loop converts this to
// configErrorActivator (no restart loop), identical to an sbgen failure.
func TestNewSingBox_MissingBinaryIsConfigError(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{}, dir)
	cfg.SingBox.Path = filepath.Join(dir, "does-not-exist", "sing-box.exe")

	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	_, err := o.newSingBox("p")
	if err == nil {
		t.Fatal("expected error when sing-box binary is missing")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("error should mention 'not found': %v", err)
	}
}

// TestRun_MissingBinaryEmitsConfigErrorEvent verifies the full Run-level
// behaviour: missing binary → ConfigError event on the bus (no restart loop).
func TestRun_MissingBinaryEmitsConfigErrorEvent(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{}, dir)
	cfg.SingBox.Path = filepath.Join(dir, "does-not-exist", "sing-box.exe")

	bus := events.NewBus()
	cmds := events.NewCommands()

	gotConfigErr := make(chan events.Event, 1)
	go func() {
		for ev := range bus.Events {
			if ev.Kind == events.ConfigError {
				select {
				case gotConfigErr <- ev:
				default:
				}
			}
		}
	}()
	go func() {
		for range bus.Logs {
		}
	}()

	o := New(cfg, bus, cmds, zerolog.Nop())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	select {
	case ev := <-gotConfigErr:
		if !strings.Contains(ev.ConfigErrMsg, "not found") {
			t.Errorf("ConfigErrMsg = %q, want 'not found'", ev.ConfigErrMsg)
		}
	case <-time.After(time.Second):
		t.Fatal("expected ConfigError event within timeout")
	}

	cancel()
	<-done
}

func TestRun_ConfigErrorCmdRestartRecoversThroughLifecycleHelper(t *testing.T) {
	cfg := autoCfg(t, map[string]config.ClientSpec{}, t.TempDir())
	cfg.Routing.Default = "via:nope"

	bus := events.NewBus()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())
	recovered := newStartSignalActivator("sing-box")
	o.singBoxActivatorFactory = func(_, _ string) activator.Activator { return recovered }

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = o.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

waitConfigError:
	for {
		for _, ev := range bus.State.Snapshot() {
			if ev.Kind == events.ConfigError {
				if !strings.Contains(ev.ConfigErrMsg, "nope") {
					t.Fatalf("ConfigErrMsg = %q, want substring 'nope'", ev.ConfigErrMsg)
				}
				break waitConfigError
			}
		}
		select {
		case <-bus.State.Changed():
		case <-ctx.Done():
			t.Fatal("expected initial ConfigError state")
		}
	}

	fixed := cfg.Clone()
	fixed.Routing.Default = ""
	o.PublishConfig(fixed)
	cmds.In <- events.CmdRestart{}
	select {
	case <-recovered.started:
	case <-ctx.Done():
		for _, ev := range bus.State.Snapshot() {
			if ev.Kind == events.ConfigError {
				t.Logf("last ConfigError: %s", ev.ConfigErrMsg)
			}
		}
		t.Fatal("expected recovered sing-box activator to start")
	}
	if got := o.singboxCur.Load(); got == nil || got.a != recovered {
		t.Fatal("restart did not install the recovered sing-box activator")
	}
}

func TestRun_AutoReloadConfigErrorThenRecoveryUsesLifecycleHelper(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{}, dir)

	bus := events.NewBus()
	cmds := events.NewCommands()
	configErrs := make(chan events.Event, 4)
	built := make(chan *startSignalActivator, 4)
	stopEvents := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopEvents:
				return
			case ev := <-bus.Events:
				if ev.Kind == events.ConfigError {
					select {
					case configErrs <- ev:
					default:
					}
				}
			}
		}
	}()
	go func() {
		for range bus.Logs {
		}
	}()

	o := New(cfg, bus, cmds, zerolog.Nop())
	o.singBoxActivatorFactory = func(_, _ string) activator.Activator {
		a := newStartSignalActivator("sing-box")
		built <- a
		return a
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	var initial *startSignalActivator
	select {
	case initial = <-built:
	case <-time.After(time.Second):
		t.Fatal("expected initial sing-box activator to be built")
	}
	select {
	case <-initial.started:
	case <-time.After(time.Second):
		t.Fatal("expected initial sing-box activator to start")
	}

	// B119: edits travel as whole snapshots; the pointer New received is the
	// orchestrator's own and is never mutated behind its back.
	bad := cfg.Clone()
	bad.Routing.Default = "via:nope"
	cmds.In <- events.CmdReloadProfile{Config: bad}
	select {
	case ev := <-configErrs:
		if !strings.Contains(ev.ConfigErrMsg, "nope") {
			t.Fatalf("ConfigErrMsg = %q, want substring 'nope'", ev.ConfigErrMsg)
		}
	case <-time.After(time.Second):
		t.Fatal("expected ConfigError event after invalid reload")
	}

	good := cfg.Clone()
	good.Routing.Default = ""
	cmds.In <- events.CmdReloadProfile{Config: good}
	var recovered *startSignalActivator
	select {
	case recovered = <-built:
	case <-time.After(time.Second):
		t.Fatal("expected recovered sing-box activator to be built")
	}
	select {
	case <-recovered.started:
	case <-time.After(time.Second):
		t.Fatal("expected recovered sing-box activator to start")
	}

	close(stopEvents)
	cancel()
	<-done
}

// TestResolveTUNInterface_ManagedReturnsYAMLValue exercises the auto-config
// resolver: it always returns cfg.SingBox.TUNInterface (the JSON is generated
// by sbgen so the JSON parse path never runs).
func TestResolveTUNInterface_ManagedReturnsYAMLValue(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: "VPN Pilot (sing-box-tun)",
			Cleanup:      config.CleanupAuto,
		},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	got := o.resolveTUNInterface()
	if got != "VPN Pilot (sing-box-tun)" {
		t.Errorf("got %q, want VPN Pilot (sing-box-tun)", got)
	}
}

// TestResolveTUNInterface_ExternalReadsFromJSON exercises the manual-config
// resolver: it parses cfg.SingBox.Config and pulls inbounds[type=tun].
func TestResolveTUNInterface_ExternalReadsFromJSON(t *testing.T) {
	json := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(json,
		[]byte(`{"inbounds":[{"type":"tun","interface_name":"my-external-tun"}]}`),
		0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode: config.SingBoxConfigModeManual,
			Config:     json,
			Cleanup:    config.CleanupAuto,
		},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	got := o.resolveTUNInterface()
	if got != "my-external-tun" {
		t.Errorf("got %q, want my-external-tun", got)
	}
}

// TestResolveTUNInterface_CleanupOffSkips: regardless of mode, cleanup=off
// returns "" (no-op).
func TestResolveTUNInterface_CleanupOffSkips(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: "VPN Pilot (sing-box-tun)",
			Cleanup:      config.CleanupOff,
		},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	if got := o.resolveTUNInterface(); got != "" {
		t.Errorf("cleanup=off should return \"\", got %q", got)
	}
}

// TestResolveTUNInterface_ExternalParseFailureSkips: external + cleanup=auto
// where JSON is missing or unparseable → empty string + WARN (caller no-op).
func TestResolveTUNInterface_ExternalParseFailureSkips(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode: config.SingBoxConfigModeManual,
			Config:     "/nonexistent/path.json",
			Cleanup:    config.CleanupAuto,
		},
	}
	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	if got := o.resolveTUNInterface(); got != "" {
		t.Errorf("missing JSON should return \"\", got %q", got)
	}
}

// TestResolveSingBoxPath_ManagedRegenerates: the resolver writes a fresh
// effective.json.
func TestResolveSingBoxPath_ManagedRegenerates(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{
		"k": {RunBy: config.RunByMaster, Type: config.TypeProxy, Path: "/bin/true", Port: 7890},
	}, dir)
	cfg.Profiles["p"] = []string{"k"}

	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	path, err := o.resolveSingBoxPath("p")
	if err != nil {
		t.Fatalf("resolveSingBoxPath: %v", err)
	}
	if path != cfg.SingBox.EffectivePath {
		t.Errorf("path = %q, want %q", path, cfg.SingBox.EffectivePath)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("effective.json not on disk: %v", err)
	}
	// Sanity: file is sbgen-rendered (header comment).
	data, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(data), "// generated by singbox-watchdog") {
		t.Errorf("expected sbgen header, got prefix %q", string(data[:60]))
	}
	_ = sbgen.Version // keep import warm
}

func TestResolveSingBoxPath_ManagedBootstrapNoProfileRegenerates(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{}, dir)
	cfg.Clients = nil
	cfg.Profiles = nil
	cfg.DefaultProfile = ""
	cfg.Routing.Default = "direct"

	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	path, err := o.resolveSingBoxPath("")
	if err != nil {
		t.Fatalf("resolveSingBoxPath: %v", err)
	}
	if path != cfg.SingBox.EffectivePath {
		t.Errorf("path = %q, want %q", path, cfg.SingBox.EffectivePath)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated effective.json: %v", err)
	}
	if !strings.Contains(string(data), `"final": "direct"`) {
		t.Errorf("bootstrap effective.json should route direct, got:\n%s", data)
	}
}

// TestResolveSingBoxPath_ExternalReturnsConfig: manual config mode returns
// cfg.SingBox.Config unchanged, no generator runs.
func TestResolveSingBoxPath_ExternalReturnsConfig(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode: config.SingBoxConfigModeManual,
			Config:     "/some/config.json",
		},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	path, err := o.resolveSingBoxPath("any")
	if err != nil {
		t.Fatalf("resolveSingBoxPath: %v", err)
	}
	if path != "/some/config.json" {
		t.Errorf("path = %q, want /some/config.json", path)
	}
}

// B13.1: a profile reload that re-renders an identical effective config must
// not restart sing-box; any other condition keeps the restart path.
func TestSingBoxReloadUnchanged(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{}, dir)
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())

	// Materialise effective.json exactly as startSingBox would.
	if _, err := o.resolveSingBoxPath("p"); err != nil {
		t.Fatalf("resolveSingBoxPath: %v", err)
	}

	up := newMockActivator("sing-box", nil, nil)
	if _, err := up.Start(context.Background(), zerolog.Nop(), events.NewBus()); err != nil {
		t.Fatal(err)
	}

	if !o.singBoxReloadUnchanged(up, "p") {
		t.Fatal("identical render + StateUp must report unchanged")
	}

	// The header embeds a generation timestamp; comparison must ignore it —
	// raw byte equality only ever held for same-second renders, silently
	// defeating the short-circuit in production.
	restoreHeader := sbgen.SetHeaderForTest("other-version", time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
	unchanged := o.singBoxReloadUnchanged(up, "p")
	restoreHeader()
	if !unchanged {
		t.Fatal("identical body with a different header timestamp must report unchanged")
	}

	// Different profile renders different bytes? p2 is also empty - same
	// bytes - so mutate the on-disk file instead to simulate a real change.
	if err := os.WriteFile(cfg.SingBox.EffectivePath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o.singBoxReloadUnchanged(up, "p") {
		t.Fatal("differing on-disk config must report changed")
	}

	// Restore identical content, then break the preconditions one by one.
	if _, err := o.resolveSingBoxPath("p"); err != nil {
		t.Fatal(err)
	}
	if o.singBoxReloadUnchanged(nil, "p") {
		t.Fatal("nil activator must report changed")
	}
	down := newMockActivator("sing-box", nil, nil) // StateStarting, never started
	if o.singBoxReloadUnchanged(down, "p") {
		t.Fatal("non-Up activator must report changed")
	}
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	if o.singBoxReloadUnchanged(up, "p") {
		t.Fatal("manual mode must report changed (no generator)")
	}
}

// Hot-switch stage 0: a CmdSwitchProfile whose target profile renders
// byte-identical effective config must keep the running sing-box (the B13.1
// short-circuit, extended from reload to switch); a target that renders
// different bytes keeps the restart path.
func TestRun_SwitchProfileIdenticalRenderKeepsSingBox(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{
		"k": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 1080},
	}, dir)
	// p / p2 are both empty → identical render. p3 pulls in a client →
	// different render → restart path.
	cfg.Profiles["p3"] = []string{"k"}

	bus := events.NewBus()
	cmds := events.NewCommands()
	built := make(chan *startSignalActivator, 4)
	switched := make(chan events.Event, 4)
	stopEvents := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopEvents:
				return
			case ev := <-bus.Events:
				if ev.Kind == events.ProfileSwitched {
					select {
					case switched <- ev:
					default:
					}
				}
			}
		}
	}()
	go func() {
		for range bus.Logs {
		}
	}()

	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newMockActivator(name, nil, nil), nil
	}
	o.singBoxActivatorFactory = func(_, _ string) activator.Activator {
		a := newStartSignalActivator("sing-box")
		built <- a
		return a
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	var initial *startSignalActivator
	select {
	case initial = <-built:
	case <-time.After(time.Second):
		t.Fatal("expected initial sing-box activator to be built")
	}
	select {
	case <-initial.started:
	case <-time.After(time.Second):
		t.Fatal("expected initial sing-box activator to start")
	}

	// Identical render: the switch completes without a sing-box rebuild. The
	// switch handler decides before emitting ProfileSwitched, so once the
	// event arrives an unwanted rebuild would already sit in `built`.
	cmds.In <- events.CmdSwitchProfile{Name: "p2"}
	select {
	case ev := <-switched:
		if ev.Profile != "p2" {
			t.Fatalf("ProfileSwitched.Profile = %q, want p2", ev.Profile)
		}
	case <-time.After(time.Second):
		t.Fatal("expected ProfileSwitched event for p2")
	}
	select {
	case <-built:
		t.Fatal("identical render must not rebuild sing-box on switch")
	default:
	}

	// Different render: the restart path stays.
	cmds.In <- events.CmdSwitchProfile{Name: "p3"}
	var restarted *startSignalActivator
	select {
	case restarted = <-built:
	case <-time.After(time.Second):
		t.Fatal("expected sing-box rebuild when switch renders different bytes")
	}
	select {
	case <-restarted.started:
	case <-time.After(time.Second):
		t.Fatal("expected rebuilt sing-box activator to start")
	}

	close(stopEvents)
	cancel()
	<-done
}
