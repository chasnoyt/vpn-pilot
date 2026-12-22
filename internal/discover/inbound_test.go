package discover

import (
	"errors"
	"net/netip"
	"testing"

	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

func inboundRow(local, remote string, state winnet.TCPState, pid uint32) winnet.TCPRow {
	return winnet.TCPRow{
		LocalAddr:  netip.MustParseAddrPort(local),
		RemoteAddr: netip.MustParseAddrPort(remote),
		State:      state,
		OwningPID:  pid,
	}
}

func withInboundSeams(t *testing.T, rows []winnet.TCPRow, rowsErr error, snap []winproc.ProcessInfo) {
	t.Helper()
	origTbl, origSnap := tcpTableFn, processSnapshotFn
	t.Cleanup(func() { tcpTableFn, processSnapshotFn = origTbl, origSnap })
	tcpTableFn = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, rowsErr }
	processSnapshotFn = func() ([]winproc.ProcessInfo, error) { return snap, nil }
}

func TestLoopbackConnectorProcess(t *testing.T) {
	rows := []winnet.TCPRow{
		// The connector we want: local 127.0.0.1:51062 -> remote 127.0.0.1:18080, PID 4242.
		inboundRow("127.0.0.1:51062", "127.0.0.1:18080", winnet.TCPStateEstab, 4242),
		// Same source port but NOT loopback -> must be ignored.
		inboundRow("10.0.0.5:51062", "10.0.0.9:18080", winnet.TCPStateEstab, 9999),
		// Loopback TIME_WAIT remnant with no owning PID -> unresolved.
		inboundRow("127.0.0.1:40000", "127.0.0.1:18080", winnet.TCPStateTimeWait, 0),
	}
	withInboundSeams(t, rows, nil, []winproc.ProcessInfo{{PID: 4242, Name: "RustDesk.exe"}})

	if name, pid := LoopbackConnectorProcess(51062, 18080); name != "RustDesk.exe" || pid != 4242 {
		t.Errorf("got %q/%d, want RustDesk.exe/4242", name, pid)
	}
	if name, pid := LoopbackConnectorProcess(51062, 9999); name != "" || pid != 0 {
		t.Errorf("wrong destPort should not match, got %q/%d", name, pid)
	}
	if name, pid := LoopbackConnectorProcess(40000, 0); name != "" || pid != 0 {
		t.Errorf("PID 0 (TIME_WAIT) should be unresolved, got %q/%d", name, pid)
	}
	if name, pid := LoopbackConnectorProcess(12345, 0); name != "" || pid != 0 {
		t.Errorf("unknown source port should be unresolved, got %q/%d", name, pid)
	}
}

func TestInboundConnections_Classification(t *testing.T) {
	rows := []winnet.TCPRow{
		inboundRow("0.0.0.0:22", "0.0.0.0:0", winnet.TCPStateListen, 100),
		inboundRow("0.0.0.0:3389", "0.0.0.0:0", winnet.TCPStateListen, 200),
		// inbound: peer connected to listener :22
		inboundRow("192.168.0.3:22", "203.0.113.7:51544", winnet.TCPStateEstab, 100),
		// inbound: peer connected to listener :3389
		inboundRow("192.168.0.3:3389", "198.51.100.4:60112", winnet.TCPStateEstab, 200),
		// outbound: local port is ephemeral, not a listener -> dropped
		inboundRow("192.168.0.3:54321", "1.1.1.1:443", winnet.TCPStateEstab, 300),
		// loopback peer on a listener port -> dropped (intra-host)
		inboundRow("127.0.0.1:22", "127.0.0.1:55000", winnet.TCPStateEstab, 100),
	}
	snap := []winproc.ProcessInfo{{PID: 100, Name: "sshd.exe"}, {PID: 200, Name: "svchost.exe"}}
	withInboundSeams(t, rows, nil, snap)

	got := InboundConnections()
	if len(got) != 2 {
		t.Fatalf("want 2 inbound conns, got %d: %+v", len(got), got)
	}
	// Sorted by LocalPort: 22 then 3389.
	if got[0].LocalPort != 22 || got[0].RemoteAddr != "203.0.113.7" || got[0].RemotePort != 51544 || got[0].ProcessName != "sshd.exe" {
		t.Errorf("conn[0] = %+v; want :22 <- 203.0.113.7:51544 sshd.exe", got[0])
	}
	if got[1].LocalPort != 3389 || got[1].RemoteAddr != "198.51.100.4" || got[1].ProcessName != "svchost.exe" {
		t.Errorf("conn[1] = %+v; want :3389 <- 198.51.100.4 svchost.exe", got[1])
	}
}

func TestInboundConnections_NoListeners(t *testing.T) {
	// An established row with no matching LISTEN row is outbound -> nothing.
	rows := []winnet.TCPRow{
		inboundRow("192.168.0.3:54321", "1.1.1.1:443", winnet.TCPStateEstab, 300),
	}
	withInboundSeams(t, rows, nil, nil)
	if got := InboundConnections(); got != nil {
		t.Errorf("no listeners should yield nil, got %+v", got)
	}
}

func TestInboundConnections_TableError(t *testing.T) {
	withInboundSeams(t, nil, errors.New("iphlpapi failed"), nil)
	if got := InboundConnections(); got != nil {
		t.Errorf("table error should yield nil, got %+v", got)
	}
}

func TestInboundConnections_IPv6Inbound(t *testing.T) {
	rows := []winnet.TCPRow{
		inboundRow("[::]:443", "[::]:0", winnet.TCPStateListen, 500),
		inboundRow("[2001:db8::1]:443", "[2001:db8::2]:40000", winnet.TCPStateEstab, 500),
		// loopback v6 peer dropped
		inboundRow("[::1]:443", "[::1]:40001", winnet.TCPStateEstab, 500),
	}
	snap := []winproc.ProcessInfo{{PID: 500, Name: "nginx.exe"}}
	withInboundSeams(t, rows, nil, snap)
	got := InboundConnections()
	if len(got) != 1 || got[0].LocalPort != 443 || got[0].RemoteAddr != "2001:db8::2" || got[0].ProcessName != "nginx.exe" {
		t.Fatalf("ipv6 inbound = %+v; want one :443 <- 2001:db8::2 nginx.exe", got)
	}
}
