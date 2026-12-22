package ui

import (
	"sort"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/discover"
)

// appEnvGroup is one row in the master (left) list: a program whose running
// instances share an identical env signature are collapsed into a single group;
// an instance whose env differs surfaces as its own group. Vars is the shared
// set (from any member — they are identical by construction). Key is stable
// across snapshots (it is the env signature, not a PID or index), so a 10s
// refresh that renumbers PIDs keeps the user's selection put.
type appEnvGroup struct {
	Name  string
	PIDs  []uint32
	Vars  []discover.AppEnvVar
	Key   string
	sev   int    // worst verdict severity across Vars, for sort + badge
	badge string // worst verdict text (used when sev>=2)
}

// Collapsed reports whether this group folds more than one process.
func (g appEnvGroup) Collapsed() bool { return len(g.PIDs) > 1 }

// Label renders the group's left-column name: "python x7 (same)" for a collapsed
// group, "python (1848)" for a single instance.
func (g appEnvGroup) Label() string {
	if g.Collapsed() {
		return g.Name + " ×" + strconv.Itoa(len(g.PIDs)) + " (same)"
	}
	pid := uint32(0)
	if len(g.PIDs) > 0 {
		pid = g.PIDs[0]
	}
	return g.Name + " (" + strconv.Itoa(int(pid)) + ")"
}

// groupAppEnv folds per-process env vars into master rows: instances of the
// same program with byte-identical env collapse together, differing instances
// split out. Sorted worst-first (problem groups on top) so the default cursor
// lands on something actionable. Pure — testable without a live process.
func groupAppEnv(vars []discover.AppEnvVar, ports map[int]bool, conflicts map[uint32]bool) []appEnvGroup {
	// Bucket vars by PID first (one process = one env).
	byPID := map[uint32][]discover.AppEnvVar{}
	order := []uint32{}
	for _, v := range vars {
		if _, seen := byPID[v.PID]; !seen {
			order = append(order, v.PID)
		}
		byPID[v.PID] = append(byPID[v.PID], v)
	}

	// Collapse processes sharing (name + env signature) into one group.
	groups := map[string]*appEnvGroup{}
	var keys []string
	for _, pid := range order {
		pv := byPID[pid]
		name := pv[0].Process
		sig := name + "\x00" + envSignature(pv)
		g, ok := groups[sig]
		if !ok {
			sev, badge := groupWorst(pv, ports, conflicts)
			g = &appEnvGroup{Name: name, Vars: pv, Key: sig, sev: sev, badge: badge}
			groups[sig] = g
			keys = append(keys, sig)
		}
		g.PIDs = append(g.PIDs, pid)
	}

	out := make([]appEnvGroup, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.PIDs, func(i, j int) bool { return g.PIDs[i] < g.PIDs[j] })
		out = append(out, *g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].sev != out[j].sev {
			return out[i].sev > out[j].sev // worst first
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].PIDs[0] < out[j].PIDs[0]
	})
	return out
}

// envSignature is a stable fingerprint of a process's whitelisted env: sorted
// "NAME=VALUE" pairs. Two processes with the same signature are folded.
func envSignature(vars []discover.AppEnvVar) string {
	parts := make([]string, 0, len(vars))
	for _, v := range vars {
		parts = append(parts, v.Name+"="+v.Value)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// groupWorst returns the worst per-var severity in a group (2 warn, 1 pilot-ok,
// 0 neutral) and its verdict text — driving sort order and the master-row badge.
// conflicts is keyed by member PID (env is identical across members, so any
// member's conflict state applies to the whole group).
func groupWorst(vars []discover.AppEnvVar, ports map[int]bool, conflicts map[uint32]bool) (int, string) {
	worstSev, worstText := -1, ""
	for _, v := range vars {
		text, sev := appEnvVerdictSpec(v, ports, conflicts[v.PID])
		if sev > worstSev {
			worstSev, worstText = sev, text
		}
	}
	if worstSev < 0 {
		worstSev = 0
	}
	return worstSev, worstText
}

// appEnvIndexOf returns the index of the group whose Key matches sel, or -1.
func appEnvIndexOf(groups []appEnvGroup, sel string) int {
	for i, g := range groups {
		if g.Key == sel {
			return i
		}
	}
	return -1
}

// resolveAppEnvSelection returns the selected group index, defaulting to 0 (the
// worst-verdict group after sort) when the stored key is unset or its process
// has since vanished.
func (m model) resolveAppEnvSelection(groups []appEnvGroup) int {
	if idx := appEnvIndexOf(groups, m.appEnvSelKey); idx >= 0 {
		return idx
	}
	return 0
}

// handleAppEnvNavKey moves the App-env master cursor with up/down (or j/k),
// scoped to the System proxy tab. Returns handled=false for any other key so the
// normal pipeline runs. Mirrors handleSysProxyActionKey's guard shape.
func (m model) handleAppEnvNavKey(msg tea.KeyMsg) (model, tea.Cmd, bool) {
	if m.popup != nil || m.activeTab != tabSysProxy {
		return m, nil, false
	}
	var delta int
	switch shortcut(msg) {
	case "up", "k":
		delta = -1
	case "down", "j":
		delta = 1
	default:
		return m, nil, false
	}
	groups := groupAppEnv(m.appEnv.Vars, pilotLocalProxyPorts(m.cfg, m.activeProfile), appEnvConflictPIDs(m.appEnv.Vars))
	if len(groups) == 0 {
		return m, nil, false
	}
	idx := m.resolveAppEnvSelection(groups)
	idx = ((idx+delta)%len(groups) + len(groups)) % len(groups)
	m.appEnvSelKey = groups[idx].Key
	return m, nil, true
}
