package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/probe"
)

func TestPolicyRowsKeepTargetAndStateInSplitPane(t *testing.T) {
	rows := []dashboardRouteRow{
		{label: "#1", match: "domain .office.example", outbound: "office", state: "target down"},
		{label: "dns1", match: "domain .office.example", outbound: "dns:office-dns"},
	}
	for _, width := range []int{54, 64, 80, 90, 120, 160} {
		got := ansi.Strip(boxed(" Policy ", renderPolicyRows(rows, 0, width, true), borderDim, width))
		for _, want := range []string{"office", "target down", "office-dns"} {
			if !strings.Contains(got, want) {
				t.Errorf("width %d: %q was clipped:\n%s", width, want, got)
			}
		}
	}
	plain := ansi.Strip(secondarySelectedLine(false, "#1  office", 64))
	focused := ansi.Strip(secondarySelectedLine(true, "#1  office", 64))
	if strings.Index(plain, "office") != strings.Index(focused, "office") {
		t.Fatal("selecting a row moved its columns")
	}
}

func TestSecondaryShortcutsRemainVisibleAtNarrowWidths(t *testing.T) {
	for _, width := range []int{60, 80, 110, 160} {
		m := model{activeTab: tabControl}
		got := ansi.Strip(m.renderCommandLegend(width))
		for _, want := range []string{"ctrl+s", "restore", "v/u", "pgup/pgdn", "quit"} {
			if !strings.Contains(got, want) {
				t.Errorf("width %d: shortcut %q is missing: %s", width, want, got)
			}
		}
		m.activeTab = tabSysProxy
		got = ansi.Strip(m.renderCommandLegend(width))
		if !strings.Contains(got, "set Pilot proxy") || !strings.Contains(got, "proxy off") {
			t.Errorf("width %d: proxy controls missing: %s", width, got)
		}
		if width >= 80 && !strings.Contains(ansi.Strip(m.renderTabBar(width)), "7 ") {
			t.Errorf("width %d: seventh tab disappeared", width)
		}
	}
}

func TestFlatTabsDoNotCreateInvisibleNavigationDepth(t *testing.T) {
	for _, tab := range []dashboardTab{tabControl, tabConnections, tabSysProxy} {
		m := model{activeTab: tab}
		m.enterFlow()
		if m.flowDepth != 0 {
			t.Fatalf("tab %d entered an invisible detail page", tab)
		}
		m.backFlow()
		if m.activeTab != tabDashboard {
			t.Fatalf("tab %d swallowed Back after Enter", tab)
		}
	}
}

func TestLiveConnectionTotalsSurviveNarrowLayout(t *testing.T) {
	m := model{clashClient: &probe.ClashClient{}, clashSnapshotAt: time.Now()}
	m.clashSnapshot.Connections = []probe.ClashConn{{
		Host: "video.example", Process: "browser.exe", Chains: []string{"office"},
		Upload: 2048, Download: 5242880,
	}}
	for _, width := range []int{80, 100, 120, 140, 160} {
		got := ansi.Strip(m.renderLiveConnectionsPanel(width))
		for _, want := range []string{"video.example", "office", "2.0 KiB", "5.0 MiB", "byte totals"} {
			if !strings.Contains(got, want) {
				t.Errorf("width %d: %q is missing: %s", width, want, got)
			}
		}
	}
}
