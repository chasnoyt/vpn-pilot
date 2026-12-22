package svctrust

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

const (
	sidUsers     = "S-1-5-32-545"
	sidAuthUsers = "S-1-5-11"
	sidSomeUser  = "S-1-5-21-1-2-3-1001"
)

type fakeInfo struct{ name string }

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return 1 }
func (f fakeInfo) Mode() fs.FileMode  { return 0 }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

// fakeFS maps absolute paths to security info. Paths missing from the map
// read as the locked-down default (SYSTEM + Administrators, admin-owned).
type fakeFS struct {
	acl     map[string]SecurityInfo
	missing map[string]bool
}

var lockedDown = SecurityInfo{
	Owner: sidAdministrators,
	ACEs: []ACE{
		{SID: sidSystem, Mask: 0x1F01FF},
		{SID: sidAdministrators, Mask: 0x1F01FF},
		{SID: sidUsers, Mask: 0x1200A9}, // read & execute
	},
}

func (f fakeFS) checker() *Checker {
	return &Checker{
		read: func(p string) (SecurityInfo, error) {
			if info, ok := f.acl[p]; ok {
				return info, nil
			}
			return lockedDown, nil
		},
		lookup: func(sid string) string { return sid },
		stat: func(p string) (fs.FileInfo, error) {
			if f.missing[p] {
				return nil, fs.ErrNotExist
			}
			return fakeInfo{name: filepath.Base(p)}, nil
		},
	}
}

func abs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestLockedDownInstallHasNoFindings(t *testing.T) {
	exe := abs(t, `C:\Program Files\vpn-pilot\bin\watchdog.exe`)
	got := fakeFS{}.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}})
	if len(got) != 0 {
		t.Fatalf("locked-down layout reported %v", got)
	}
}

func TestUserWritableBinaryIsFlagged(t *testing.T) {
	exe := abs(t, `C:\svc\bin\watchdog.exe`)
	f := fakeFS{acl: map[string]SecurityInfo{
		exe: {Owner: sidAdministrators, ACEs: append(append([]ACE(nil), lockedDown.ACEs...), ACE{SID: sidAuthUsers, Mask: 0x1301BF})}, // Modify
	}}
	got := f.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}})
	if len(got) != 1 || got[0].Object != exe || got[0].Principal != sidAuthUsers {
		t.Fatalf("want one finding on the binary for Authenticated Users, got %v", got)
	}
	if !strings.Contains(got[0].Problem, "delete or rename it") {
		t.Fatalf("problem text should name the rights, got %q", got[0].Problem)
	}
}

func TestUntrustedOwnerIsFlaggedEvenWithCleanDACL(t *testing.T) {
	cfgPath := abs(t, `C:\svc\config.yaml`)
	info := lockedDown
	info.Owner = sidSomeUser
	f := fakeFS{acl: map[string]SecurityInfo{cfgPath: info}}
	got := f.checker().Check([]Target{{Role: "config", Path: cfgPath}})
	if len(got) != 1 || !strings.Contains(got[0].Problem, "owned by") {
		t.Fatalf("want an ownership finding, got %v", got)
	}
}

func TestExecutableDirectoryMustNotAcceptNewFiles(t *testing.T) {
	exe := abs(t, `C:\svc\bin\sing-box.exe`)
	dir := filepath.Dir(exe)
	addFile := SecurityInfo{Owner: sidAdministrators, ACEs: append(append([]ACE(nil), lockedDown.ACEs...), ACE{SID: sidUsers, Mask: rightWriteData})}
	f := fakeFS{acl: map[string]SecurityInfo{dir: addFile}}

	if got := f.checker().Check([]Target{{Role: "sing-box binary", Path: exe, Exec: true}}); len(got) != 1 || got[0].Object != dir {
		t.Fatalf("an executable's directory that accepts new files must be flagged (DLL planting), got %v", got)
	}
	// The same directory is fine for a non-executable target: adding a file
	// next to config.yaml cannot replace config.yaml.
	cfgPath := filepath.Join(dir, "config.yaml")
	if got := f.checker().Check([]Target{{Role: "config", Path: cfgPath}}); len(got) != 0 {
		t.Fatalf("add-file on a config directory is not a replacement path, got %v", got)
	}
}

func TestAncestorThatAllowsRenamingTheTreeIsFlagged(t *testing.T) {
	exe := abs(t, `D:\apps\vpn-pilot\bin\watchdog.exe`)
	root := abs(t, `D:\apps`)
	// Authenticated Users may delete children of D:\apps — they can move
	// D:\apps\vpn-pilot away and put their own tree in its place.
	f := fakeFS{acl: map[string]SecurityInfo{
		root: {Owner: sidAdministrators, ACEs: append(append([]ACE(nil), lockedDown.ACEs...), ACE{SID: sidAuthUsers, Mask: rightDeleteChild})},
	}}
	got := f.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}})
	if len(got) != 1 || got[0].Object != root {
		t.Fatalf("want one finding on the ancestor, got %v", got)
	}
	// GENERIC_WRITE on a far ancestor only allows creating new entries, which
	// cannot displace the existing tree.
	f.acl[root] = SecurityInfo{Owner: sidAdministrators, ACEs: append(append([]ACE(nil), lockedDown.ACEs...), ACE{SID: sidAuthUsers, Mask: rightGenericWr | rightAppendData})}
	if got := f.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}}); len(got) != 0 {
		t.Fatalf("create-only rights on a far ancestor are not a finding, got %v", got)
	}
}

func TestInheritOnlyAndPlaceholderACEsAreIgnored(t *testing.T) {
	exe := abs(t, `C:\svc\bin\watchdog.exe`)
	dir := filepath.Dir(exe)
	f := fakeFS{acl: map[string]SecurityInfo{
		dir: {Owner: sidAdministrators, ACEs: append(append([]ACE(nil), lockedDown.ACEs...),
			ACE{SID: sidAuthUsers, Mask: 0x1301BF, InheritOnly: true}, // applies to children, not this dir
			ACE{SID: sidCreatorOwner, Mask: 0x10000000},
		)},
	}}
	if got := f.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}}); len(got) != 0 {
		t.Fatalf("inherit-only / CREATOR OWNER entries do not grant rights on the object, got %v", got)
	}
}

func TestNullDACLAndMissingFile(t *testing.T) {
	exe := abs(t, `C:\svc\bin\watchdog.exe`)
	dir := filepath.Dir(exe)
	f := fakeFS{
		acl:     map[string]SecurityInfo{dir: {Owner: sidAdministrators, NullDACL: true}},
		missing: map[string]bool{exe: true},
	}
	got := f.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}})
	if len(got) != 1 || got[0].Object != dir || !strings.Contains(got[0].Problem, "no DACL") {
		t.Fatalf("a missing binary in a no-DACL directory can be planted; want that finding, got %v", got)
	}
}

func TestTargetsForConfigCoversEverythingTheServiceExecutes(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{Path: `C:\svc\bin\sing-box\sing-box.exe`},
		Clients: map[string]config.ClientSpec{
			"ovpn":   {RunBy: config.RunByMaster, Path: `C:\OpenVPN\bin\openvpn.exe`},
			"cisco":  {RunBy: config.RunByCLI, CLI: `C:\Cisco\vpncli.exe`},
			"karing": {RunBy: config.RunByUser},
		},
	}
	got := TargetsForConfig(cfg, `C:\svc\config.yaml`, `C:\svc\bin\watchdog.exe`)
	var roles []string
	for _, tg := range got {
		roles = append(roles, tg.Role)
	}
	want := `watchdog binary|config|sing-box binary|client "cisco" CLI|client "ovpn" binary`
	if strings.Join(roles, "|") != want {
		t.Fatalf("roles = %q, want %q", strings.Join(roles, "|"), want)
	}
	for _, tg := range got {
		if tg.Role == "config" && tg.Exec {
			t.Fatal("config is read, not executed")
		}
		if tg.Role != "config" && !tg.Exec {
			t.Fatalf("%s must be marked executable", tg.Role)
		}
	}
}

func TestSummarizeNamesWhoPerObjectNearestFirst(t *testing.T) {
	exe := abs(t, `C:\svc\bin\watchdog.exe`)
	dir := filepath.Dir(exe)
	f := fakeFS{acl: map[string]SecurityInfo{
		exe: {Owner: sidSomeUser, ACEs: []ACE{{SID: sidAuthUsers, Mask: rightWriteData}}},
		dir: {Owner: sidAdministrators, ACEs: []ACE{{SID: sidUsers, Mask: rightDeleteChild}}},
	}}
	lines := Summarize(f.checker().Check([]Target{{Role: "watchdog binary", Path: exe, Exec: true}}), 4)
	want := []string{
		"watchdog binary " + exe + " can be changed by non-administrators:",
		"    " + exe + " <- " + sidSomeUser + " (owner), " + sidAuthUsers,
		"    " + dir + " <- " + sidUsers,
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("Summarize =\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
