// Package svctrust answers one question for the service install (B118): can
// anyone who is not an administrator change what the watchdog will execute
// as LocalSystem?
//
// Under NSSM the watchdog runs as LocalSystem, and it runs whatever the
// config tells it to: sing-box, every run_by: master client (`path` + `args`
// go straight to exec.CommandContext) and every run_by: cli client. So a
// config file, a binary, or a directory on the way to either that a standard
// user can modify is a local privilege escalation to SYSTEM on the next
// service restart. This package reads the owner and DACL of each such file
// and of every directory above it and reports the ways an untrusted principal
// could swap the content:
//
//   - the object itself grants write / delete / permission / ownership rights;
//   - the object is owned by an untrusted principal (the owner can always
//     rewrite the DACL);
//   - the immediate parent directory lets them delete or replace children, or
//     — for executables — drop new files next to the binary (DLL planting);
//   - any ancestor lets them rename the directory the file lives in (DELETE on
//     it, or DELETE_CHILD on its parent) and put their own tree in its place.
//
// Trusted principals are SYSTEM, BUILTIN\Administrators and TrustedInstaller.
// Everyone else is untrusted, deliberately including the installing admin's
// own user SID: a non-elevated process in that user's session carries that
// SID, and it is exactly the attacker this check exists for.
//
// Known limits, stated so nobody reads more into a clean result: deny ACEs
// are ignored (a finding may be a false positive where a deny ACE cancels
// it); only plain allow ACEs are evaluated; files a client reads through its
// own arguments (an OpenVPN profile with `up` scripts, say) are not followed.
package svctrust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"singbox-watchdog/internal/config"
)

// Access-mask bits that matter here (winnt.h). For directories the low bits
// mean ADD_FILE / ADD_SUBDIRECTORY / DELETE_CHILD.
const (
	rightWriteData   = 0x00000002 // file: write data; dir: add file
	rightAppendData  = 0x00000004 // file: append; dir: add subdirectory
	rightWriteEA     = 0x00000010
	rightDeleteChild = 0x00000040 // dir only
	rightDelete      = 0x00010000
	rightWriteDAC    = 0x00040000
	rightWriteOwner  = 0x00080000
	rightGenericAll  = 0x10000000
	rightGenericWr   = 0x40000000
)

// Trusted well-known SIDs.
const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	sidTrustedInst    = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	sidCreatorOwner   = "S-1-3-0" // placeholder SID; never matches a token
	sidOwnerRights    = "S-1-3-4" // rights go to the owner, whom the owner check covers
)

// ACE is one allow entry of a DACL, reduced to what the evaluation needs.
type ACE struct {
	SID         string
	Mask        uint32
	InheritOnly bool // applies to children only, not to this object
}

// SecurityInfo is an object's owner and DACL. NullDACL means the object has
// no DACL at all, which Windows treats as "everyone may do everything".
type SecurityInfo struct {
	Owner    string
	NullDACL bool
	ACEs     []ACE
}

// Target is a file the service depends on. Exec marks a file the service
// executes; its directory is then also checked for file creation.
type Target struct {
	Role string // human label, e.g. "sing-box binary"
	Path string
	Exec bool
}

// Finding is one way an untrusted principal can change a target.
type Finding struct {
	Role      string // the target's role
	Target    string // the target file
	Object    string // file or directory the problem sits on
	Principal string // account name when resolvable, else the SID
	Problem   string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s %s: %s — %s", f.Role, f.Target, f.Object, f.Problem)
}

// Checker evaluates targets. The zero value is not usable; New wires the
// platform reader.
type Checker struct {
	read   func(path string) (SecurityInfo, error)
	lookup func(sid string) string
	stat   func(path string) (fs.FileInfo, error)
}

// New returns a Checker backed by the live file system security API. On
// non-Windows builds every read fails, so every object reports as unreadable.
func New() *Checker {
	return &Checker{read: readSecurity, lookup: lookupAccount, stat: os.Stat}
}

// Check evaluates every target and returns the findings sorted for stable
// output. An unreadable security descriptor is itself a finding: a check that
// cannot see is not a pass.
func (c *Checker) Check(targets []Target) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, t := range targets {
		if strings.TrimSpace(t.Path) == "" {
			continue
		}
		abs, err := filepath.Abs(t.Path)
		if err != nil {
			continue
		}
		key := strings.ToLower(abs) + "\x00" + t.Role
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c.checkTarget(Target{Role: t.Role, Path: abs, Exec: t.Exec})...)
	}
	// Per target, nearest object first: the file, then its directory, then
	// upwards — the nearest problem is the one worth fixing first.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return len(out[i].Object) > len(out[j].Object)
	})
	return out
}

// Summarize renders findings for a terminal or a log: one header per target,
// then at most perTarget object lines (nearest first) naming who can change
// that object. The rights themselves stay in Finding.Problem for callers that
// want them; a person fixing permissions needs the "who" and the "where".
func Summarize(findings []Finding, perTarget int) []string {
	var lines []string
	for i := 0; i < len(findings); {
		target, role := findings[i].Target, findings[i].Role
		var objects []string
		who := map[string][]string{}
		j := i
		for ; j < len(findings) && findings[j].Target == target; j++ {
			f := findings[j]
			if _, ok := who[f.Object]; !ok {
				objects = append(objects, f.Object)
			}
			label := f.Principal
			switch {
			case strings.HasPrefix(f.Problem, "owned by"):
				label += " (owner)"
			case label == "":
				label = f.Problem // no DACL / unreadable
			}
			if !contains(who[f.Object], label) {
				who[f.Object] = append(who[f.Object], label)
			}
		}
		lines = append(lines, fmt.Sprintf("%s %s can be changed by non-administrators:", role, target))
		for k, o := range objects {
			if perTarget > 0 && k == perTarget {
				lines = append(lines, fmt.Sprintf("    ... and %d more location(s) above it", len(objects)-perTarget))
				break
			}
			names := who[o]
			if len(names) > 4 {
				names = append(names[:4:4], fmt.Sprintf("+%d more", len(who[o])-4))
			}
			lines = append(lines, fmt.Sprintf("    %s <- %s", o, strings.Join(names, ", ")))
		}
		i = j
	}
	return lines
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (c *Checker) checkTarget(t Target) []Finding {
	var out []Finding
	add := func(object, sid, problem string) {
		principal := ""
		if sid != "" {
			principal = c.lookup(sid)
		}
		out = append(out, Finding{Role: t.Role, Target: t.Path, Object: object, Principal: principal, Problem: problem})
	}

	// The file itself. A missing file is not an ACL problem (doctor reports
	// it), but its directory still matters: whoever can create it there
	// decides what runs.
	if _, err := c.stat(t.Path); err == nil {
		c.evaluate(t.Path, fileRisk, add)
	} else if !errors.Is(err, fs.ErrNotExist) {
		add(t.Path, "", fmt.Sprintf("cannot stat (%v)", err))
	}

	// The directory chain, nearest first.
	child := t.Path
	for dir := filepath.Dir(t.Path); ; dir = filepath.Dir(dir) {
		mask := uint32(rightDeleteChild | rightWriteDAC | rightWriteOwner | rightGenericAll)
		if dir == filepath.Dir(t.Path) {
			// The directory the target lives in: replacing or deleting the
			// target, and for an executable also planting files beside it.
			mask |= rightGenericWr
			if t.Exec {
				mask |= rightWriteData
			}
		}
		c.evaluate(dir, mask, add)
		// DELETE on the child directory lets it be renamed away; the child
		// file's own DELETE is already covered by fileRisk.
		if child != t.Path {
			c.evaluateOnly(child, rightDelete, add)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		child = dir
	}
	return out
}

// fileRisk is what makes a file replaceable or rewritable.
const fileRisk = rightWriteData | rightAppendData | rightWriteEA | rightDelete |
	rightWriteDAC | rightWriteOwner | rightGenericAll | rightGenericWr

// evaluate reports untrusted ownership and any untrusted allow ACE whose mask
// intersects risk.
func (c *Checker) evaluate(object string, risk uint32, add func(object, sid, problem string)) {
	info, err := c.read(object)
	if err != nil {
		add(object, "", fmt.Sprintf("cannot read permissions (%v)", err))
		return
	}
	if info.Owner != "" && !trusted(info.Owner) {
		add(object, info.Owner, fmt.Sprintf("owned by %s, who can rewrite its permissions", c.lookup(info.Owner)))
	}
	c.aces(object, info, risk, add)
}

// evaluateOnly checks ACEs against risk without the owner check (used for the
// DELETE-on-child pass, whose owner was already evaluated as a directory).
func (c *Checker) evaluateOnly(object string, risk uint32, add func(object, sid, problem string)) {
	info, err := c.read(object)
	if err != nil || info.NullDACL {
		return // already reported by the directory pass
	}
	c.aces(object, info, risk, add)
}

func (c *Checker) aces(object string, info SecurityInfo, risk uint32, add func(object, sid, problem string)) {
	if info.NullDACL {
		add(object, "", "has no DACL: everyone has full access")
		return
	}
	for _, a := range info.ACEs {
		if a.InheritOnly || trusted(a.SID) || a.SID == sidCreatorOwner || a.SID == sidOwnerRights {
			continue
		}
		if hit := a.Mask & risk; hit != 0 {
			add(object, a.SID, fmt.Sprintf("%s may %s", c.lookup(a.SID), describe(hit)))
		}
	}
}

func trusted(sid string) bool {
	switch sid {
	case sidSystem, sidAdministrators, sidTrustedInst:
		return true
	}
	return false
}

func describe(mask uint32) string {
	var parts []string
	for _, r := range []struct {
		bit  uint32
		text string
	}{
		{rightGenericAll, "do anything (GENERIC_ALL)"},
		{rightGenericWr, "write (GENERIC_WRITE)"},
		{rightWriteData, "write data / add files"},
		{rightAppendData, "append / add subdirectories"},
		{rightWriteEA, "write extended attributes"},
		{rightDelete, "delete or rename it"},
		{rightDeleteChild, "delete or rename its children"},
		{rightWriteDAC, "change its permissions"},
		{rightWriteOwner, "take ownership"},
	} {
		if mask&r.bit != 0 {
			parts = append(parts, r.text)
		}
	}
	return strings.Join(parts, ", ")
}

// TargetsForConfig lists what the service would execute or trust for cfg:
// the watchdog binary, the config file, sing-box, and every run_by: master /
// cli client binary across all profiles. A cli command given as a bare name
// is resolved through PATH the way the activator would; one that does not
// resolve is skipped (the activator fails on it anyway).
func TargetsForConfig(cfg *config.Config, cfgPath, exePath string) []Target {
	targets := []Target{
		{Role: "watchdog binary", Path: exePath, Exec: true},
		{Role: "config", Path: cfgPath},
	}
	if cfg == nil {
		return targets
	}
	if cfg.SingBox.Path != "" {
		targets = append(targets, Target{Role: "sing-box binary", Path: cfg.SingBox.Path, Exec: true})
	}
	names := make([]string, 0, len(cfg.Clients))
	for name := range cfg.Clients {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := cfg.Clients[name]
		switch config.NormalizeRunBy(spec.RunBy) {
		case config.RunByMaster:
			if spec.Path != "" {
				targets = append(targets, Target{Role: fmt.Sprintf("client %q binary", name), Path: resolveExec(spec.Path), Exec: true})
			}
		case config.RunByCLI:
			if spec.CLI != "" {
				if p := resolveExec(spec.CLI); p != "" {
					targets = append(targets, Target{Role: fmt.Sprintf("client %q CLI", name), Path: p, Exec: true})
				}
			}
		}
	}
	return targets
}

func resolveExec(p string) string {
	if filepath.IsAbs(p) || strings.ContainsAny(p, `\/`) {
		return p
	}
	if found, err := exec.LookPath(p); err == nil {
		return found
	}
	return ""
}
