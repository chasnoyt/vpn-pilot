//go:build windows

package winproc

import (
	"os"
	"strings"
	"testing"
)

func TestSnapshot_ContainsSelf(t *testing.T) {
	procs, err := Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	if len(procs) == 0 {
		t.Fatal("Snapshot() returned no processes; expected at least the test runner")
	}
	selfPID := uint32(os.Getpid())
	for _, p := range procs {
		if p.PID == selfPID {
			return
		}
	}
	t.Errorf("Snapshot() did not include self PID %d (got %d procs)", selfPID, len(procs))
}

func TestSnapshot_StripsExeSuffix(t *testing.T) {
	procs, err := Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	for _, p := range procs {
		if strings.HasSuffix(p.Name, ".exe") {
			t.Errorf("Name %q should not end in .exe", p.Name)
		}
	}
}

func TestSnapshotNames_ContainsSelfWithoutPaths(t *testing.T) {
	procs, err := SnapshotNames()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, p := range procs {
		if p.Path != "" {
			t.Fatal("name-only snapshot must not query image paths")
		}
		if p.PID == uint32(os.Getpid()) {
			found = true
			if p.Name == "" || strings.HasSuffix(p.Name, ".exe") || p.PPID == 0 {
				t.Fatalf("incomplete self identity: %+v", p)
			}
		}
	}
	if !found {
		t.Fatal("name-only snapshot omitted self")
	}
}
