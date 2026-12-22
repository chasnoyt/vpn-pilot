//go:build windows

package winnet

import (
	"testing"
	"unsafe"
)

// TestMibTcprowOwnerPidSize guards the MIB_TCPROW_OWNER_PID layout: 6 DWORD
// fields, all uint32 → 24 bytes on amd64.
func TestMibTcprowOwnerPidSize(t *testing.T) {
	const wantSize = 24
	got := unsafe.Sizeof(mibTcprowOwnerPid{})
	if got != wantSize {
		t.Fatalf("sizeof(mibTcprowOwnerPid) = %d, want %d", got, wantSize)
	}
}

// TestMibTcp6rowOwnerPidSize guards the MIB_TCP6ROW_OWNER_PID layout:
// 16 (LocalAddr) + 4 (LocalScopeId) + 4 (LocalPort) + 16 (RemoteAddr) +
// 4 (RemoteScopeId) + 4 (RemotePort) + 4 (State) + 4 (OwningPid) = 56.
func TestMibTcp6rowOwnerPidSize(t *testing.T) {
	const wantSize = 56
	got := unsafe.Sizeof(mibTcp6rowOwnerPid{})
	if got != wantSize {
		t.Fatalf("sizeof(mibTcp6rowOwnerPid) = %d, want %d", got, wantSize)
	}
}

// TestNtohs validates the DWORD-packed-network-byte-order → host port decode.
// The Windows convention: port stored in low 16 bits of DWORD with bytes in
// network byte order. So port 80 (host 0x0050) lands on the wire as bytes
// [0x00, 0x50] → DWORD value 0x00005000 on little-endian Windows.
func TestNtohs(t *testing.T) {
	cases := []struct {
		dword uint32
		want  uint16
	}{
		{0x5000, 80},          // port 80 = 0x0050 host = 0x5000 network-in-DWORD
		{0x901F, 8080},        // port 8080 = 0x1F90 host = 0x901F network-in-DWORD
		{0xFFFF5000, 80},      // upper 16 bits are ignored — Windows leaves them uninitialised
	}
	for _, tc := range cases {
		if got := ntohs(tc.dword); got != tc.want {
			t.Errorf("ntohs(%#x) = %d, want %d", tc.dword, got, tc.want)
		}
	}
}

func TestTCPTable_Listen_ReturnsRows(t *testing.T) {
	rows, err := TCPTable(TCPTableListen)
	if err != nil {
		t.Fatalf("TCPTable(Listen) error: %v", err)
	}
	// Most Windows hosts have at least one TCP listener; locked-down systems
	// may have none, so don't fail on zero rows — but every returned row must
	// be a valid LISTEN with a populated local AddrPort.
	for i, r := range rows {
		if r.State != TCPStateListen {
			t.Errorf("rows[%d]: State = %d, want %d (Listen)", i, r.State, TCPStateListen)
		}
		if !r.LocalAddr.IsValid() {
			t.Errorf("rows[%d]: LocalAddr invalid: %v", i, r.LocalAddr)
		}
	}
}
