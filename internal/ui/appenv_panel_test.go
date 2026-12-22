package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/discover"
)

// appEnvModel builds a model with the sysproxy test config (18080 http-bridge,
// 1080 socks, karing:3067) and a warm transparency timestamp so the panel
// renders rows rather than the cold-start placeholder.
func appEnvModel(vars []discover.AppEnvVar) model {
	return model{
		cfg:            sysProxyTestConfig(),
		activeProfile:  "p",
		activeTab:      tabSysProxy,
		transparencyAt: time.Unix(1_700_000_000, 0),
		appEnv: discover.AppEnvInfo{
			Vars:    vars,
			Scanned: 3,
			At:      time.Unix(1_700_000_000, 0),
		},
	}
}

// appEnvGroupKey resolves the stable selection key for the group named `name`.
func appEnvGroupKey(t *testing.T, m model, name string) string {
	t.Helper()
	groups := groupAppEnv(m.appEnv.Vars,
		pilotLocalProxyPorts(m.cfg, m.activeProfile), appEnvConflictPIDs(m.appEnv.Vars))
	for _, g := range groups {
		if g.Name == name {
			return g.Key
		}
	}
	t.Fatalf("group %q not found among %d groups", name, len(groups))
	return ""
}

func TestRenderAppEnvPanel_MasterListsAll_DetailFollowsSelection(t *testing.T) {
	m := appEnvModel([]discover.AppEnvVar{
		{PID: 100, Process: "git", Name: "HTTPS_PROXY", Value: "127.0.0.1:18080", Class: discover.ClassProxy},
		{PID: 200, Process: "curl", Name: "HTTP_PROXY", Value: "http://10.0.0.1:8080", Class: discover.ClassProxy},
	})
	out := m.renderAppEnvPanel(120)
	// Master lists BOTH programs (no name duplication per var).
	if !strings.Contains(out, "git") || !strings.Contains(out, "curl") {
		t.Errorf("master should list both programs:\n%s", out)
	}
	// Default selection is the worst group (curl bypass), so the detail shows it.
	if !strings.Contains(out, "bypass — not Pilot") {
		t.Errorf("detail should show the bypass verdict for the default (worst) selection:\n%s", out)
	}

	// Selecting git surfaces the Pilot-match verdict in the detail block.
	m.appEnvSelKey = appEnvGroupKey(t, m, "git")
	out = m.renderAppEnvPanel(120)
	if !strings.Contains(out, "→ Pilot") {
		t.Errorf("selecting git should show the Pilot-match verdict:\n%s", out)
	}
}

func TestRenderAppEnvPanel_IgnoredAndConflict(t *testing.T) {
	m := appEnvModel([]discover.AppEnvVar{
		{PID: 300, Process: "java", Name: "HTTP_PROXY", Value: "http://10.0.0.1:3128", Class: discover.ClassProxy, Ignored: true, Note: "JVM ignores HTTP_PROXY"},
		{PID: 400, Process: "node", Name: "HTTP_PROXY", Value: "http://a:1", Class: discover.ClassProxy},
		{PID: 400, Process: "node", Name: "ALL_PROXY", Value: "http://b:2", Class: discover.ClassProxy},
	})
	// java selected -> ignored verdict + its quirk note.
	m.appEnvSelKey = appEnvGroupKey(t, m, "java")
	out := m.renderAppEnvPanel(120)
	if !strings.Contains(out, "ignored by app") {
		t.Errorf("expected ignored verdict for JVM var:\n%s", out)
	}
	if !strings.Contains(out, "JVM ignores HTTP_PROXY") {
		t.Errorf("expected the per-var quirk note in the detail block:\n%s", out)
	}
	// node selected -> conflict verdict.
	m.appEnvSelKey = appEnvGroupKey(t, m, "node")
	out = m.renderAppEnvPanel(120)
	if !strings.Contains(out, "conflicts") {
		t.Errorf("expected conflict verdict for node's disagreeing proxy vars:\n%s", out)
	}
}

func TestRenderAppEnvPanel_Empty(t *testing.T) {
	m := appEnvModel(nil)
	out := m.renderAppEnvPanel(120)
	if !strings.Contains(out, "No proxy/CA/bypass env var set") {
		t.Errorf("expected empty-state copy:\n%s", out)
	}
}

func TestGroupAppEnv_CollapseIdenticalSplitDiffering(t *testing.T) {
	ports := map[int]bool{18080: true}
	vars := []discover.AppEnvVar{
		{PID: 1848, Process: "python", Name: "HTTP_PROXY", Value: "127.0.0.1:18080", Class: discover.ClassProxy},
		{PID: 2748, Process: "python", Name: "HTTP_PROXY", Value: "127.0.0.1:18080", Class: discover.ClassProxy},
		{PID: 7740, Process: "python", Name: "HTTP_PROXY", Value: "127.0.0.1:18080", Class: discover.ClassProxy},
		{PID: 9999, Process: "python", Name: "HTTP_PROXY", Value: "10.0.0.1:8080", Class: discover.ClassProxy}, // differs
	}
	groups := groupAppEnv(vars, ports, appEnvConflictPIDs(vars))
	if len(groups) != 2 {
		t.Fatalf("want 2 groups (1 collapsed + 1 differing), got %d: %+v", len(groups), groups)
	}
	// Worst-first: the differing bypass instance (sev 2) sorts above the pilot trio (sev 1).
	if groups[0].Collapsed() || len(groups[0].PIDs) != 1 || groups[0].PIDs[0] != 9999 {
		t.Errorf("group[0] should be the lone differing PID 9999: %+v", groups[0])
	}
	if !groups[1].Collapsed() || len(groups[1].PIDs) != 3 {
		t.Errorf("group[1] should collapse the 3 identical PIDs: %+v", groups[1])
	}
	if !strings.Contains(groups[1].Label(), "×3 (same)") {
		t.Errorf("collapsed label = %q, want '×3 (same)'", groups[1].Label())
	}
}

func TestGroupAppEnv_StableKeyAcrossPIDRenumber(t *testing.T) {
	ports := map[int]bool{}
	a := []discover.AppEnvVar{{PID: 100, Process: "go", Name: "HTTP_PROXY", Value: "10.0.0.1:8080", Class: discover.ClassProxy}}
	b := []discover.AppEnvVar{{PID: 200, Process: "go", Name: "HTTP_PROXY", Value: "10.0.0.1:8080", Class: discover.ClassProxy}}
	ga := groupAppEnv(a, ports, nil)
	gb := groupAppEnv(b, ports, nil)
	if ga[0].Key != gb[0].Key {
		t.Errorf("same env, different PID should yield same key: %q vs %q", ga[0].Key, gb[0].Key)
	}
}

func TestHandleAppEnvNavKey_MovesAndWraps(t *testing.T) {
	m := appEnvModel([]discover.AppEnvVar{
		{PID: 100, Process: "git", Name: "HTTPS_PROXY", Value: "127.0.0.1:18080", Class: discover.ClassProxy}, // sev 1
		{PID: 200, Process: "curl", Name: "HTTP_PROXY", Value: "http://10.0.0.1:8080", Class: discover.ClassProxy}, // sev 2
	})
	curlKey := appEnvGroupKey(t, m, "curl") // sorts first (worst)
	gitKey := appEnvGroupKey(t, m, "git")

	// From default (key unset -> index 0 = curl), down moves to git.
	m2, _, handled := m.handleAppEnvNavKey(keyMsgFor("down"))
	if !handled {
		t.Fatal("down should be handled on the sysproxy tab")
	}
	if m2.appEnvSelKey != gitKey {
		t.Errorf("after down, sel = %q, want git %q", m2.appEnvSelKey, gitKey)
	}
	// Down again wraps back to curl.
	m3, _, _ := m2.handleAppEnvNavKey(keyMsgFor("down"))
	if m3.appEnvSelKey != curlKey {
		t.Errorf("after wrap, sel = %q, want curl %q", m3.appEnvSelKey, curlKey)
	}
}

func TestHandleAppEnvNavKey_IgnoresOffTabAndOtherKeys(t *testing.T) {
	m := appEnvModel([]discover.AppEnvVar{
		{PID: 100, Process: "git", Name: "HTTPS_PROXY", Value: "127.0.0.1:18080", Class: discover.ClassProxy},
	})
	if _, _, handled := m.handleAppEnvNavKey(keyMsgFor("a")); handled {
		t.Error("non-navigation key should not be handled")
	}
	m.activeTab = tabControl
	if _, _, handled := m.handleAppEnvNavKey(keyMsgFor("down")); handled {
		t.Error("navigation off the sysproxy tab should not be handled")
	}
}

func TestAppEnvConflictPIDs(t *testing.T) {
	vars := []discover.AppEnvVar{
		{PID: 1, Value: "http://a:1", Class: discover.ClassProxy},
		{PID: 1, Value: "http://a:1", Class: discover.ClassProxy}, // same target -> no conflict
		{PID: 2, Value: "http://a:1", Class: discover.ClassProxy},
		{PID: 2, Value: "http://b:2", Class: discover.ClassProxy}, // differ -> conflict
		{PID: 3, Value: "localhost,x", Class: discover.ClassBypass},
	}
	got := appEnvConflictPIDs(vars)
	if got[1] {
		t.Errorf("PID 1 should not be a conflict")
	}
	if !got[2] {
		t.Errorf("PID 2 should be a conflict")
	}
	if got[3] {
		t.Errorf("bypass-only PID 3 should not be a conflict")
	}
}
