package ui

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

// karingGuardTestSeams installs deterministic stubs for the package
// seams used by detectKaringGuardState. Restores via t.Cleanup.
func karingGuardTestSeams(t *testing.T, lockPath string, selfPid int, fileData []byte, fileErr error) {
	t.Helper()
	origPath, origPid, origRead := karingGuardLockPathFn, karingGuardSelfPidFn, karingGuardReadFileFn
	karingGuardLockPathFn = func() string { return lockPath }
	karingGuardSelfPidFn = func() int { return selfPid }
	karingGuardReadFileFn = func(path string) ([]byte, error) {
		if path != lockPath {
			t.Fatalf("ReadFile called with %q, want %q", path, lockPath)
		}
		return fileData, fileErr
	}
	t.Cleanup(func() {
		karingGuardLockPathFn = origPath
		karingGuardSelfPidFn = origPid
		karingGuardReadFileFn = origRead
	})
}

func karingGuardCfg(kind string) *config.Config {
	return &config.Config{
		DefaultProfile: "p",
		Profiles: map[string][]string{
			"p": {"sn-vpn"},
		},
		Clients: map[string]config.ClientSpec{
			"sn-vpn": {
				RunBy: config.RunByUser,
				Type:  config.TypeProxy,
				Kind:  kind,
				Port:  10808,
			},
		},
	}
}

func TestDetectKaringGuardState_NotApplicableTunnelOnly(t *testing.T) {
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, nil, fs.ErrNotExist)
	cfg := &config.Config{
		DefaultProfile: "p",
		Profiles:       map[string][]string{"p": {"ac"}},
		Clients: map[string]config.ClientSpec{
			"ac": {RunBy: config.RunByUser, Type: config.TypeTunnel, Kind: config.KindCisco, Adapter: "Cisco AnyConnect"},
		},
	}
	snap := detectKaringGuardState(cfg, "")
	if snap.state != karingGuardNotApplicable {
		t.Fatalf("state = %v, want NotApplicable", snap.state)
	}
	if len(snap.qualifying) != 0 {
		t.Fatalf("qualifying = %v, want empty", snap.qualifying)
	}
}

func TestDetectKaringGuardState_InactiveNoLock(t *testing.T) {
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, nil, fs.ErrNotExist)
	snap := detectKaringGuardState(karingGuardCfg(config.KindKaring), "")
	if snap.state != karingGuardInactive {
		t.Fatalf("state = %v, want Inactive", snap.state)
	}
	if len(snap.qualifying) != 1 || snap.qualifying[0] != "sn-vpn" {
		t.Fatalf("qualifying = %v, want [sn-vpn]", snap.qualifying)
	}
}

func TestDetectKaringGuardState_ActiveWhenPidMatches(t *testing.T) {
	lock := []byte(`{"schema":1,"watchdog_pid":4242,"adapter_names":["Karing TUN Network Adapter"]}`)
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, lock, nil)
	snap := detectKaringGuardState(karingGuardCfg(config.KindKaring), "")
	if snap.state != karingGuardActive {
		t.Fatalf("state = %v, want Active (snap=%+v)", snap.state, snap)
	}
	if snap.lockPid != 4242 {
		t.Fatalf("lockPid = %d, want 4242", snap.lockPid)
	}
	if len(snap.adapterNames) != 1 || snap.adapterNames[0] != "Karing TUN Network Adapter" {
		t.Fatalf("adapterNames = %v", snap.adapterNames)
	}
}

func TestDetectKaringGuardState_StaleWhenPidMismatch(t *testing.T) {
	lock := []byte(`{"schema":1,"watchdog_pid":9999,"adapter_name":"Karing TUN Network Adapter"}`)
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, lock, nil)
	snap := detectKaringGuardState(karingGuardCfg(config.KindV2rayN), "")
	if snap.state != karingGuardStale {
		t.Fatalf("state = %v, want Stale", snap.state)
	}
	if snap.lockPid != 9999 || snap.selfPid != 4242 {
		t.Fatalf("pids: lock=%d self=%d, want 9999 vs 4242", snap.lockPid, snap.selfPid)
	}
	if len(snap.adapterNames) != 1 {
		t.Fatalf("adapter_name fallback failed, got %v", snap.adapterNames)
	}
}

func TestDetectKaringGuardState_StaleOnParseError(t *testing.T) {
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, []byte("not json"), nil)
	snap := detectKaringGuardState(karingGuardCfg(config.KindHiddify), "")
	if snap.state != karingGuardStale {
		t.Fatalf("state = %v, want Stale", snap.state)
	}
	if snap.parseErr == nil {
		t.Fatalf("parseErr should be set on JSON error")
	}
}

func TestDetectKaringGuardState_StaleOnReadError(t *testing.T) {
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, nil, errors.New("permission denied"))
	snap := detectKaringGuardState(karingGuardCfg(config.KindThrone), "")
	if snap.state != karingGuardStale {
		t.Fatalf("state = %v, want Stale (read error not IsNotExist)", snap.state)
	}
}

func TestDetectKaringGuardState_AllProxySelfTunKindsQualify(t *testing.T) {
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, nil, fs.ErrNotExist)
	for _, kind := range []string{config.KindKaring, config.KindV2rayN, config.KindHiddify, config.KindThrone, config.KindHapp} {
		t.Run(kind, func(t *testing.T) {
			snap := detectKaringGuardState(karingGuardCfg(kind), "")
			if snap.state != karingGuardInactive {
				t.Fatalf("kind %q -> state %v, want Inactive", kind, snap.state)
			}
		})
	}
}

func TestDetectKaringGuardState_NilCfgIsNotApplicable(t *testing.T) {
	karingGuardTestSeams(t, "/tmp/x.lock", 4242, nil, fs.ErrNotExist)
	snap := detectKaringGuardState(nil, "")
	if snap.state != karingGuardNotApplicable {
		t.Fatalf("state = %v, want NotApplicable", snap.state)
	}
}

func TestKaringGuardLineBody_ActiveAdapterList(t *testing.T) {
	body := karingGuardLineBody(karingGuardSnapshot{
		state:        karingGuardActive,
		selfPid:      4242,
		adapterNames: []string{"Karing TUN", "v2rayN TUN"},
	})
	if !strings.Contains(body, "ACTIVE") {
		t.Errorf("body should mention ACTIVE: %q", body)
	}
	if !strings.Contains(body, "Karing TUN") || !strings.Contains(body, "v2rayN TUN") {
		t.Errorf("body should list both adapters: %q", body)
	}
	if !strings.Contains(body, "4242") {
		t.Errorf("body should include selfPid: %q", body)
	}
}

func TestKaringGuardLineBody_InactiveSuggestsWrapper(t *testing.T) {
	body := karingGuardLineBody(karingGuardSnapshot{
		state:      karingGuardInactive,
		qualifying: []string{"karing"},
	})
	if !strings.Contains(body, "INACTIVE") {
		t.Errorf("body = %q", body)
	}
	if !strings.Contains(body, "start.ps1") {
		t.Errorf("body should suggest start.ps1: %q", body)
	}
}

func TestKaringGuardLineBody_StaleShowsBothPids(t *testing.T) {
	body := karingGuardLineBody(karingGuardSnapshot{
		state:   karingGuardStale,
		lockPid: 9999,
		selfPid: 4242,
	})
	if !strings.Contains(body, "STALE") {
		t.Errorf("body = %q", body)
	}
	if !strings.Contains(body, "9999") || !strings.Contains(body, "4242") {
		t.Errorf("body should include both pids: %q", body)
	}
}

func TestKaringGuardLineBody_NotApplicableEmpty(t *testing.T) {
	body := karingGuardLineBody(karingGuardSnapshot{state: karingGuardNotApplicable})
	if body != "" {
		t.Errorf("NotApplicable should produce empty body, got %q", body)
	}
}

func TestRenderKaringGuardLine_NotApplicableSkips(t *testing.T) {
	out := renderKaringGuardLine(karingGuardSnapshot{state: karingGuardNotApplicable}, 80)
	if out != "" {
		t.Errorf("NotApplicable should render empty, got %q", out)
	}
}

func TestDefaultKaringGuardLockPath_NonEmptyOnNormalRun(t *testing.T) {
	got := defaultKaringGuardLockPath()
	if _, err := os.Executable(); err == nil && got == "" {
		t.Errorf("expected non-empty path when os.Executable succeeded, got %q", got)
	}
	if got != "" && !strings.HasSuffix(got, ".karing-tun-guard.lock") {
		t.Errorf("path should end with .karing-tun-guard.lock, got %q", got)
	}
}
