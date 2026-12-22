package discover

import (
	"net"
	"regexp"
	"sort"
	"strings"

	"singbox-watchdog/internal/winnet"
)

// AdapterKind is a coarse classification of a network adapter derived from
// its InterfaceDescription and Name. Used by the doctor to warn when a
// physical NIC accidentally ends up in singbox.tun_adapters, and by the
// wizard to sort the picker list so VPN-looking adapters surface first.
type AdapterKind int

const (
	KindUnknown AdapterKind = iota
	KindPhysical
	KindWinTun
	KindTAP
	KindOpenVPN
	KindAnyConnect
	KindLoopback
)

func (k AdapterKind) String() string {
	switch k {
	case KindPhysical:
		return "physical"
	case KindWinTun:
		return "wintun"
	case KindTAP:
		return "tap"
	case KindOpenVPN:
		return "openvpn"
	case KindAnyConnect:
		return "anyconnect"
	case KindLoopback:
		return "loopback"
	}
	return "unknown"
}

// Adapter is one row of the enumerated adapter list. Description comes from
// the IF_TABLE2 (iphlpapi!GetIfTable2 via internal/winnet) — richer than
// net.Interface can provide on Windows. When the syscall is unavailable
// (non-Windows stub, kernel error) Description is empty and classification
// falls back to Name-only heuristics.
type Adapter struct {
	Name        string
	Description string
	Status      string
	Up          bool
	Kind        AdapterKind
}

// ifTableFn is the test seam. Production wires winnet.IfTable2; tests
// substitute closures returning synthetic IfRow2 slices.
var ifTableFn = winnet.IfTable2

const (
	ifTypeSoftwareLoopback = 24 // IF_TYPE_SOFTWARE_LOOPBACK
)

// Adapters returns every network interface the OS reports, classified into
// a Kind. Hidden / admin-disabled adapters are included because GetIfTable2
// enumerates them unconditionally — matching the previous
// `Get-NetAdapter -IncludeHidden` behavior. On winnet failure the function
// degrades to net.Interfaces() so callers always get at least the bare
// list (Up flag, no description).
func Adapters() []Adapter {
	if rows, err := ifTableFn(); err == nil && len(rows) > 0 {
		return adaptersFromIfTable(rows)
	}
	return adaptersFromNetInterfaces()
}

func adaptersFromIfTable(rows []winnet.IfRow2) []Adapter {
	out := make([]Adapter, 0, len(rows))
	for _, r := range rows {
		name := strings.TrimSpace(r.Alias)
		if name == "" {
			continue
		}
		if isNDISFilterSubBinding(name) {
			// NDIS Lightweight Filter sub-binding row — e.g.
			// "OpenVPN TAP-Windows6-Npcap Packet Driver (NPCAP)-0000".
			// Windows publishes one IF_ROW per filter attached to a
			// base adapter; these rows are diagnostic-only and never
			// serve as routing or bind_interface targets. They also
			// inherit the parent's Description so classifyAdapter
			// returns the same Kind (OpenVPN, AnyConnect, …) which
			// would otherwise multiply the per-client SIGNAL list in
			// the TUI by the count of bound LWF drivers. Skip them
			// here so every consumer (TUI signal, doctor, wizard,
			// FindAdapter) sees only the base adapter.
			continue
		}
		a := Adapter{
			Name:        name,
			Description: r.Description,
			Status:      ifRowStatusString(r),
			Up:          r.OperStatusUp,
			Kind:        classifyAdapter(name, r.Description),
		}
		if r.IfType == ifTypeSoftwareLoopback {
			a.Kind = KindLoopback
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// ifRowStatusString preserves the pre-rewrite contract: "Disabled" only when
// administratively disabled, "Up" / "Down" otherwise. Downstream code in
// internal/control/adapters.go gates the Enable/Disable buttons on this exact
// "Disabled" string (case-insensitive).
func ifRowStatusString(r winnet.IfRow2) string {
	if r.AdminDown {
		return "Disabled"
	}
	if r.OperStatusUp {
		return "Up"
	}
	return "Down"
}

// adaptersFromNetInterfaces is the cross-platform fallback. Used on non-Windows
// (winnet stub returns ErrUnsupported) and on the rare Windows kernel failure.
// No description, no admin-disabled distinction — just Name + Up.
func adaptersFromNetInterfaces() []Adapter {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]Adapter, 0, len(ifaces))
	for _, ifc := range ifaces {
		if isNDISFilterSubBinding(ifc.Name) {
			continue
		}
		up := ifc.Flags&net.FlagUp != 0
		a := Adapter{
			Name: ifc.Name,
			Up:   up,
			Kind: classifyAdapter(ifc.Name, ""),
		}
		if ifc.Flags&net.FlagLoopback != 0 {
			a.Kind = KindLoopback
		}
		if up {
			a.Status = "Up"
		} else {
			a.Status = "Down"
		}
		out = append(out, a)
	}
	return out
}

// ndisFilterSubBindingRe matches the canonical NDIS Lightweight Filter
// instance-row naming convention: a base adapter name followed by the
// filter driver's display name and a 4-digit instance counter starting
// from "-0000". The pattern is anchored on the trailing "-NNNN" because
// the middle segment can contain anything (Npcap, QoS, WFP MAC layers,
// Hyper-V Virtual Switch Extensions, …). Real adapters never end in a
// dash + four digits — this is a Windows-reserved naming form for the
// MIB_IF_ROW2 rows that GetIfTable2 publishes per attached filter.
var ndisFilterSubBindingRe = regexp.MustCompile(`-\d{4}$`)

// isNDISFilterSubBinding reports whether name is the alias of an NDIS
// filter sub-binding row rather than a real adapter. Such rows are not
// usable as routing targets / bind_interface values; the watchdog
// should treat them as if they did not exist.
func isNDISFilterSubBinding(name string) bool {
	return ndisFilterSubBindingRe.MatchString(strings.TrimSpace(name))
}

// classifyAdapter picks an AdapterKind from the Description first (strong
// signal when available), falling back to Name-based heuristics. Intentionally
// permissive: Unknown is the default and only becomes a WARN when it appears
// somewhere unexpected (e.g. singbox.tun_adapters).
func classifyAdapter(name, description string) AdapterKind {
	d := strings.ToLower(description)
	n := strings.ToLower(name)

	switch {
	case strings.Contains(d, "wintun"):
		return KindWinTun
	case strings.Contains(d, "tap-windows"), strings.Contains(d, "tap-win32"):
		return KindTAP
	case strings.Contains(d, "openvpn"):
		return KindOpenVPN
	case strings.Contains(d, "cisco anyconnect"), strings.Contains(d, "anyconnect virtual"),
		strings.Contains(d, "cisco secure client"), strings.Contains(d, "anyconnect vpn"):
		return KindAnyConnect
	}

	// Physical / common Windows-localised names.
	physicalSubstrings := []string{
		"ethernet", "wi-fi", "wifi", "wireless", "bluetooth",
		"realtek", "intel(r) ethernet", "marvell", "broadcom", "atheros",
		"подключение по локальной сети", "беспроводная сеть",
		"локальной сети", "беспроводная",
	}
	for _, s := range physicalSubstrings {
		if strings.Contains(d, s) || strings.Contains(n, s) {
			return KindPhysical
		}
	}

	// Name-based fallback for VPN adapters when Description is empty.
	switch {
	case strings.HasPrefix(n, "tun-"), strings.HasPrefix(n, "wg-"), strings.HasPrefix(n, "tap-"),
		strings.HasSuffix(n, "-tun"), strings.Contains(n, "sing-box-tun"), strings.Contains(n, "singbox-tun"):
		return KindWinTun
	case strings.Contains(n, "wintun"):
		return KindWinTun
	case strings.Contains(n, "wireguard"):
		return KindWinTun
	case strings.Contains(n, "openvpn"):
		return KindOpenVPN
	case strings.Contains(n, "anyconnect"), strings.Contains(n, "cisco"):
		return KindAnyConnect
	}

	return KindUnknown
}

// FindAdapter looks up one Adapter by name using the same case-insensitive
// match semantics as process.AdapterPresent (exact EqualFold OR substring on
// lowered name). Returns zero-Adapter and false when nothing matches.
func FindAdapter(name string) (Adapter, bool) {
	needle := strings.ToLower(name)
	for _, a := range Adapters() {
		if strings.EqualFold(a.Name, name) || strings.Contains(strings.ToLower(a.Name), needle) {
			return a, true
		}
	}
	return Adapter{}, false
}
