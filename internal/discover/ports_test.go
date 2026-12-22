package discover

import (
	"errors"
	"net/netip"
	"testing"

	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

func TestParseNetstatTCPListeners(t *testing.T) {
	raw := `
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1136
  TCP    127.0.0.1:3067         0.0.0.0:0              LISTENING       24748
  TCP    127.0.0.1:3067         127.0.0.1:55473        ESTABLISHED     71284
  TCP    [::]:7890              [::]:0                 LISTENING       42
`
	got := parseNetstatTCPListeners(raw)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(got), got)
	}
	if got[1].Port != 3067 || got[1].PID != 24748 {
		t.Fatalf("karing listener not parsed: %+v", got)
	}
	if got[2].Port != 7890 || got[2].PID != 42 {
		t.Fatalf("ipv6 listener not parsed: %+v", got)
	}
}

func TestLocalAddressPort(t *testing.T) {
	cases := map[string]int{
		"127.0.0.1:3067": 3067,
		"0.0.0.0:135":    135,
		"[::]:7890":      7890,
		"bad":            0,
	}
	for in, want := range cases {
		got, ok := localAddressPort(in)
		if want == 0 {
			if ok {
				t.Fatalf("localAddressPort(%q) ok=true, want false", in)
			}
			continue
		}
		if !ok || got != want {
			t.Fatalf("localAddressPort(%q) = %d,%v; want %d,true", in, got, ok, want)
		}
	}
}

func TestListeningPorts_UsesTCPTableSeam(t *testing.T) {
	origTCP := tcpTableFn
	origProc := processSnapshotFn
	t.Cleanup(func() {
		tcpTableFn = origTCP
		processSnapshotFn = origProc
	})
	tcpTableFn = func(class winnet.TCPTableClass) ([]winnet.TCPRow, error) {
		if class != winnet.TCPTableListen {
			t.Fatalf("expected TCPTableListen, got %d", class)
		}
		return []winnet.TCPRow{
			{LocalAddr: mustAddrPort("0.0.0.0:1080"), State: winnet.TCPStateListen, OwningPID: 4242},
		}, nil
	}
	processSnapshotFn = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{{PID: 4242, Name: "v2rayn"}}, nil
	}
	ports := ListeningPorts()
	if len(ports) != 1 {
		t.Fatalf("want 1 port, got %d: %+v", len(ports), ports)
	}
	if ports[0].Port != 1080 || ports[0].PID != 4242 || ports[0].ProcessName != "v2rayn" {
		t.Fatalf("port not assembled correctly: %+v", ports[0])
	}
}

func TestListeningPorts_DeduplicatesByPort(t *testing.T) {
	origTCP := tcpTableFn
	origProc := processSnapshotFn
	t.Cleanup(func() {
		tcpTableFn = origTCP
		processSnapshotFn = origProc
	})
	tcpTableFn = func(_ winnet.TCPTableClass) ([]winnet.TCPRow, error) {
		return []winnet.TCPRow{
			{LocalAddr: mustAddrPort("0.0.0.0:7890"), State: winnet.TCPStateListen, OwningPID: 1},
			{LocalAddr: mustAddrPort("[::]:7890"), State: winnet.TCPStateListen, OwningPID: 1},
			{LocalAddr: mustAddrPort("0.0.0.0:1080"), State: winnet.TCPStateListen, OwningPID: 2},
		}, nil
	}
	processSnapshotFn = func() ([]winproc.ProcessInfo, error) {
		return nil, errors.New("no enrichment")
	}
	ports := ListeningPorts()
	if len(ports) != 2 {
		t.Fatalf("dedup failed: %+v", ports)
	}
}

func TestEnrichWithProcessNames_Tolerates_SnapshotError(t *testing.T) {
	orig := processSnapshotFn
	t.Cleanup(func() { processSnapshotFn = orig })
	processSnapshotFn = func() ([]winproc.ProcessInfo, error) {
		return nil, errors.New("access denied")
	}
	ports := []Port{{Port: 1080, PID: 42}}
	enrichWithProcessNames(ports)
	if ports[0].ProcessName != "" {
		t.Errorf("expected empty ProcessName on snapshot error, got %q", ports[0].ProcessName)
	}
}

func mustAddrPort(s string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		panic(err)
	}
	return ap
}
