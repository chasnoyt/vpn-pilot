//go:build windows

package svctrust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// setDACL replaces path's DACL with a protected one built from SDDL, so the
// test does not depend on what the temp directory inherits.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// TestReadSecurityOnRealFile drives the live reader: a file whose protected
// DACL grants Everyone full control must produce an Everyone finding on the
// file itself, and the same file locked to SYSTEM + Administrators must not.
func TestReadSecurityOnRealFile(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "watchdog.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Keep the test's own account able to clean up afterwards.
	defer setDACL(t, exe, "D:P(A;;FA;;;WD)")

	setDACL(t, exe, "D:P(A;;FA;;;WD)")
	info, err := readSecurity(exe)
	if err != nil {
		t.Fatal(err)
	}
	var everyone bool
	for _, a := range info.ACEs {
		if a.SID == "S-1-1-0" && a.Mask&rightWriteData != 0 {
			everyone = true
		}
	}
	if !everyone {
		t.Fatalf("expected an Everyone full-control ACE, got %+v", info.ACEs)
	}
	c := New()
	var onFile []Finding
	for _, f := range c.Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}}) {
		if f.Object == exe && f.Principal != "" && !strings.Contains(f.Problem, "owned by") {
			onFile = append(onFile, f)
		}
	}
	if len(onFile) != 1 {
		t.Fatalf("want one ACE finding on the file, got %v", onFile)
	}

	setDACL(t, exe, "D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	for _, f := range c.Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}}) {
		if f.Object == exe && !strings.Contains(f.Problem, "owned by") {
			t.Fatalf("a SYSTEM+Administrators-only file must have no ACE finding, got %v", f)
		}
	}
}
