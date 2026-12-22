package egressaudit

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

func TestLiveConnections_FiltersToEstablished(t *testing.T) {
	origTCP := tcpTableFn
	origProc := processSnapshotFn
	t.Cleanup(func() {
		tcpTableFn = origTCP
		processSnapshotFn = origProc
	})
	tcpTableFn = func(class winnet.TCPTableClass) ([]winnet.TCPRow, error) {
		if class != winnet.TCPTableAll {
			t.Fatalf("expected TCPTableAll, got %d", class)
		}
		return []winnet.TCPRow{
			{
				LocalAddr:  netip.MustParseAddrPort("192.168.1.5:54321"),
				RemoteAddr: netip.MustParseAddrPort("203.0.113.10:443"),
				State:      winnet.TCPStateEstab,
				OwningPID:  4242,
			},
			{
				LocalAddr:  netip.MustParseAddrPort("0.0.0.0:1080"),
				RemoteAddr: netip.MustParseAddrPort("0.0.0.0:0"),
				State:      winnet.TCPStateListen,
				OwningPID:  4243,
			},
		}, nil
	}
	processSnapshotFn = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{
			{PID: 4242, Name: "karing", Path: `C:\Karing\karing.exe`},
		}, nil
	}
	conns, err := LiveConnections(context.Background(), 3*time.Second)
	if err != nil {
		t.Fatalf("LiveConnections error: %v", err)
	}
	if len(conns) != 1 {
		t.Fatalf("expected 1 established connection, got %d: %#v", len(conns), conns)
	}
	got := conns[0]
	if got.RemoteAddress != "203.0.113.10" || got.RemotePort != 443 {
		t.Errorf("remote: %#v", got)
	}
	if got.ProcessName != "karing" || got.ProcessPath != `C:\Karing\karing.exe` {
		t.Errorf("process attribution: %#v", got)
	}
}

func TestAnalyze_KaringLearnsUnknownEndpoint(t *testing.T) {
	cfg := auditTestConfig()
	cfg.Security.EgressAudit.Clients = map[string]config.EgressAuditPolicy{
		"karing": {
			Allow: []config.EgressEndpoint{{Address: "198.51.100.10", Port: 443}},
		},
	}
	findings := Analyze(cfg, "default", []Connection{
		{RemoteAddress: "198.51.100.10", RemotePort: 443, ProcessName: "karing"},
		{RemoteAddress: "127.0.0.1", RemotePort: 9090, ProcessName: "karing"},
		{RemoteAddress: "203.0.113.20", RemotePort: 443, ProcessName: "karing"},
	})
	if len(findings) != 1 {
		t.Fatalf("findings = %#v, want one unknown endpoint warning", findings)
	}
	f := findings[0]
	if f.Client != "karing" || f.Field != "security.egress_audit.clients.karing" {
		t.Fatalf("unexpected finding identity: %#v", f)
	}
	if !strings.Contains(f.Message, "203.0.113.20:443") {
		t.Fatalf("finding did not include learned endpoint: %#v", f)
	}
	if strings.Contains(f.Message, "198.51.100.10") || strings.Contains(f.Message, "127.0.0.1") {
		t.Fatalf("finding included allowed or loopback endpoint: %#v", f)
	}
}

func TestAnalyze_AutoTargetsActiveKnownProxyClientsWhenNoExplicitClients(t *testing.T) {
	cfg := auditTestConfig()
	cfg.Clients["hiddify"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindHiddify,
		Port:  2334,
	}
	cfg.Clients["generic-proxy"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindGeneric,
		Port:  1080,
	}
	cfg.Profiles["default"] = []string{"karing", "hiddify", "generic-proxy"}
	cfg.Security.EgressAudit.Clients = nil
	findings := Analyze(cfg, "default", []Connection{
		{RemoteAddress: "203.0.113.20", RemotePort: 443, ProcessName: "karing"},
		{RemoteAddress: "203.0.113.21", RemotePort: 443, ProcessName: "hiddify"},
		{RemoteAddress: "203.0.113.22", RemotePort: 443, ProcessName: "generic-proxy"},
	})
	if len(findings) != 2 {
		t.Fatalf("expected active known proxy findings, got %#v", findings)
	}
	clients := map[string]bool{}
	for _, f := range findings {
		clients[f.Client] = true
	}
	if !clients["karing"] || !clients["hiddify"] || clients["generic-proxy"] {
		t.Fatalf("unexpected audit clients: %#v", findings)
	}
}

func TestAnalyze_AllowCIDR(t *testing.T) {
	cfg := auditTestConfig()
	cfg.Security.EgressAudit.Clients = map[string]config.EgressAuditPolicy{
		"karing": {
			Allow: []config.EgressEndpoint{{Address: "203.0.113.0/24", Port: 443}},
		},
	}
	findings := Analyze(cfg, "default", []Connection{
		{RemoteAddress: "203.0.113.20", RemotePort: 443, ProcessName: "karing"},
	})
	if len(findings) != 0 {
		t.Fatalf("CIDR-allowed endpoint should not warn: %#v", findings)
	}
}

func auditTestConfig() *config.Config {
	return &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {
				RunBy: config.RunByMaster,
				Type:  config.TypeProxy,
				Kind:  config.KindKaring,
				Path:  `C:\Karing\karing.exe`,
				Port:  3067,
			},
		},
		Profiles:       map[string][]string{"default": {"karing"}},
		DefaultProfile: "default",
		Security: config.Security{
			EgressAudit: config.EgressAudit{
				Enabled: true,
				Mode:    config.EgressAuditModeLearn,
			},
		},
	}
}
