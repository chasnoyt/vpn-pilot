package leakwatch

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"singbox-watchdog/internal/config"
)

// PortsFileName is where the pilot publishes its port map, relative to the
// working directory (bin\). External tooling reads it instead of hard-coding
// port numbers.
const PortsFileName = "ports.json"

// PortsFileVersion is bumped when the shape changes incompatibly. A reader that
// does not recognise the version must ignore the file rather than guess.
const PortsFileVersion = 1

// PortsFile is the published contract between the pilot and anything outside it
// that needs to know which local ports belong to whom.
//
// Why this exists (2026-09-15): the machine's failover proxy kept a hard-coded
// "last resort" port pointing at the underlay. The pilot then reclaimed that
// very port for an inbound of its own, and the failover silently became a third
// route into the pilot — so a pilot restart took the last resort down together
// with the primary, exactly the single point of failure that leg existed to
// remove. Nothing was wrong in either program; the two simply disagreed about
// who owned a number, and no test could see the disagreement because each side
// was internally consistent.
//
// Publishing the map turns that disagreement into something a reader can check
// at startup: Pilot lists ports the pilot binds (never usable as a bypass of
// the pilot), Underlay lists the proxy-client ports it dials or knows about
// (the only sound choice for a path that must survive the pilot being down).
type PortsFile struct {
	Version   int         `json:"version"`
	UpdatedAt time.Time   `json:"updated_at"`
	Pilot     []PortEntry `json:"pilot_ports"`
	Underlay  []PortEntry `json:"underlay_ports"`
}

// PortEntry is one local TCP port with enough context to be acted on.
type PortEntry struct {
	Port int    `json:"port"`
	Role string `json:"role"`
	// Tag is the sing-box inbound tag for pilot ports; empty otherwise.
	Tag string `json:"tag,omitempty"`
	// Client is the configured client name for underlay ports; empty otherwise.
	Client string `json:"client,omitempty"`
}

// Roles carried in PortEntry.Role.
const (
	RoleInbound  = "inbound"        // sing-box inbound bound by the pilot
	RoleBridge   = "egress-bridge"  // the watchdog's own HTTP CONNECT front
	RoleStandby  = "egress-standby" // shared durable front the watchdog may hold
	RoleUpstream = "upstream"       // underlay port the pilot dials
	RoleSibling  = "sibling"        // other port of the same underlay
)

// BuildPortsFile projects the config into the published map.
func BuildPortsFile(cfg *config.Config, now time.Time) PortsFile {
	pf := PortsFile{Version: PortsFileVersion, UpdatedAt: now}
	if cfg == nil {
		return pf
	}

	seen := map[int]bool{}
	add := func(dst *[]PortEntry, e PortEntry) {
		if e.Port <= 0 || e.Port > 65535 || seen[e.Port] {
			return
		}
		seen[e.Port] = true
		*dst = append(*dst, e)
	}

	for _, s := range SeatsForConfig(cfg) {
		add(&pf.Pilot, PortEntry{Port: s.Port, Role: RoleInbound, Tag: s.Tag})
	}
	if cfg.EgressBridge.Enabled {
		add(&pf.Pilot, PortEntry{Port: portOf(cfg.EgressBridge.Listen), Role: RoleBridge})
		add(&pf.Pilot, PortEntry{Port: portOf(cfg.EgressBridge.Standby.Listen), Role: RoleStandby})
	}
	for _, d := range DoorsForConfig(cfg) {
		role := RoleSibling
		if d.Dialled {
			role = RoleUpstream
		}
		add(&pf.Underlay, PortEntry{Port: d.Port, Role: role, Client: d.Client})
	}

	sort.Slice(pf.Pilot, func(i, j int) bool { return pf.Pilot[i].Port < pf.Pilot[j].Port })
	sort.Slice(pf.Underlay, func(i, j int) bool { return pf.Underlay[i].Port < pf.Underlay[j].Port })
	return pf
}

// portOf extracts the port from a "host:port" listen address; 0 when absent or
// unparseable (an empty standby listen is the normal "no standby" state).
func portOf(addr string) int {
	if addr == "" {
		return 0
	}
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return 0
	}
	return n
}

// WritePortsFile publishes the map at path, atomically: readers poll this file
// at their own startup and must never observe a half-written one. A write
// failure is returned rather than logged here — publishing is best-effort from
// the caller's point of view, and the caller owns the log.
func WritePortsFile(path string, cfg *config.Config, now time.Time) (PortsFile, error) {
	pf := BuildPortsFile(cfg, now)
	blob, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		return pf, fmt.Errorf("encode ports file: %w", err)
	}
	blob = append(blob, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ports-*.json")
	if err != nil {
		return pf, fmt.Errorf("create temp ports file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeded

	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return pf, fmt.Errorf("write ports file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return pf, fmt.Errorf("close ports file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return pf, fmt.Errorf("publish ports file: %w", err)
	}
	return pf, nil
}
