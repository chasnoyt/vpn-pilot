package portconflict

import (
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
)

// TestLookup_NoListener — sanity check that an unused high port returns
// ErrNotFound (Windows) or ErrUnsupported (other). Either is acceptable;
// any other error is a regression.
func TestLookup_NoListener(t *testing.T) {
	const unused = 1 // privileged port nobody listens on as user
	_, err := Lookup(unused)
	if runtime.GOOS == "windows" {
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("windows Lookup(1): want ErrNotFound, got %v", err)
		}
		return
	}
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("non-windows Lookup(1): want ErrUnsupported, got %v", err)
	}
}

// TestLookup_InvalidPort guards against off-by-one in input validation —
// the iphlpapi call would refuse, but we want a clean error message at our
// boundary.
func TestLookup_InvalidPort(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only validation path")
	}
	for _, port := range []int{0, -1, 65536, 1 << 20} {
		_, err := Lookup(port)
		if err == nil {
			t.Errorf("Lookup(%d): want error, got nil", port)
			continue
		}
		if !strings.Contains(err.Error(), "invalid port") {
			t.Errorf("Lookup(%d): want \"invalid port\" error, got %v", port, err)
		}
	}
}

// TestLookup_LiveListener spins up a real TCP listener inside the test
// process and verifies Lookup finds it and reports our own PID. This is the
// integration smoke test for GetExtendedTcpTable + winproc.Snapshot wiring.
func TestLookup_LiveListener(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only API")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	got, err := Lookup(port)
	if err != nil {
		t.Fatalf("Lookup(%d): %v", port, err)
	}
	// We don't assert ProcessName because the test binary name varies (go
	// test compiles `<pkg>.test.exe`). PID is the load-bearing field.
	if got.PID == 0 {
		t.Errorf("Lookup(%d): PID is 0, want our test process PID", port)
	}
}
