// Package control contains explicit, user-triggered Windows network control
// actions. These functions are never called from a background reconciler.
package control

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/winnet"
)

const DefaultCompetingMetric = 9999

type MetricChange struct {
	InterfaceAlias  string
	InterfaceIndex  int
	AddressFamily   string
	OldMetric       int
	NewMetric       int
	ConnectionState string
}

type MetricResult struct {
	Changes []MetricChange
	Skipped []string
}

// RestoreChange describes one IP interface whose manually overridden metric is
// about to be cleared back to AutomaticMetric=Enabled. OldMetric is the value
// observed in the snapshot before the restore call.
type RestoreChange struct {
	InterfaceAlias  string
	InterfaceIndex  int
	AddressFamily   string
	OldMetric       int
	ConnectionState string
}

type RestoreResult struct {
	Changes []RestoreChange
	Skipped []string
}

var (
	setNetIPInterfaceMetricFn          = setNetIPInterfaceMetric
	setNetIPInterfaceAutomaticMetricFn = setNetIPInterfaceAutomaticMetric
)

func PenalizeCompetingTUNMetrics(ctx context.Context, cfg *config.Config, profile string, metric int) (MetricResult, error) {
	if metric <= 0 {
		metric = DefaultCompetingMetric
	}
	snap, err := routediag.LiveSnapshot(ctx, 3*time.Second)
	if err != nil {
		return MetricResult{}, err
	}
	changes := MetricTargets(cfg, profile, snap, metric)
	result := MetricResult{Changes: make([]MetricChange, 0, len(changes))}
	for _, change := range changes {
		if err := setNetIPInterfaceMetricFn(ctx, change.InterfaceIndex, change.AddressFamily, change.NewMetric); err != nil {
			return result, fmt.Errorf("set %s/%s metric on ifIndex %d: %w",
				change.InterfaceAlias, change.AddressFamily, change.InterfaceIndex, err)
		}
		result.Changes = append(result.Changes, change)
	}
	if len(result.Changes) == 0 {
		result.Skipped = append(result.Skipped, "no competing VPN-like IP interfaces need a lower-priority metric")
	}
	return result, nil
}

func MetricTargets(cfg *config.Config, profile string, snap routediag.Snapshot, metric int) []MetricChange {
	if metric <= 0 {
		metric = DefaultCompetingMetric
	}
	targets := competingAdapterAliases(cfg, snap)
	if len(targets) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []MetricChange
	for _, ipif := range snap.IPInterfaces {
		if !targetAlias(targets, ipif.InterfaceAlias) {
			continue
		}
		family := normalizedAddressFamily(ipif.AddressFamily)
		if family == "" || ipif.InterfaceIndex <= 0 || ipif.InterfaceMetric >= metric {
			continue
		}
		key := fmt.Sprintf("%d/%s", ipif.InterfaceIndex, family)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, MetricChange{
			InterfaceAlias:  ipif.InterfaceAlias,
			InterfaceIndex:  ipif.InterfaceIndex,
			AddressFamily:   family,
			OldMetric:       ipif.InterfaceMetric,
			NewMetric:       metric,
			ConnectionState: ipif.ConnectionState,
		})
	}
	for _, route := range snap.DefaultRoutes {
		if route.InterfaceIndex <= 0 || route.InterfaceMetric >= metric || !targetAlias(targets, route.InterfaceAlias) {
			continue
		}
		family := "IPv4"
		if route.DestinationPrefix == "::/0" {
			family = "IPv6"
		}
		key := fmt.Sprintf("%d/%s", route.InterfaceIndex, family)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, MetricChange{
			InterfaceAlias: route.InterfaceAlias,
			InterfaceIndex: route.InterfaceIndex,
			AddressFamily:  family,
			OldMetric:      route.InterfaceMetric,
			NewMetric:      metric,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].InterfaceAlias, out[j].InterfaceAlias) {
			return strings.ToLower(out[i].InterfaceAlias) < strings.ToLower(out[j].InterfaceAlias)
		}
		return out[i].AddressFamily < out[j].AddressFamily
	})
	return out
}

// RestoreCompetingTUNMetrics flips AutomaticMetric back to Enabled on VPN-like
// IP interfaces whose metric is currently pinned at-or-above threshold
// (typically because PenalizeCompetingTUNMetrics had set it to threshold).
// sing-box's own TUN is never touched. Interfaces with AutomaticMetric already
// Enabled, or with a manually low metric below threshold, are left alone — the
// caller is undoing a prior penalize, not blanket-resetting unrelated user
// metrics.
func RestoreCompetingTUNMetrics(ctx context.Context, cfg *config.Config, profile string, threshold int) (RestoreResult, error) {
	if threshold <= 0 {
		threshold = DefaultCompetingMetric
	}
	snap, err := routediag.LiveSnapshot(ctx, 3*time.Second)
	if err != nil {
		return RestoreResult{}, err
	}
	changes := RestoreTargets(cfg, profile, snap, threshold)
	result := RestoreResult{Changes: make([]RestoreChange, 0, len(changes))}
	for _, change := range changes {
		if err := setNetIPInterfaceAutomaticMetricFn(ctx, change.InterfaceIndex, change.AddressFamily); err != nil {
			return result, fmt.Errorf("restore %s/%s metric on ifIndex %d: %w",
				change.InterfaceAlias, change.AddressFamily, change.InterfaceIndex, err)
		}
		result.Changes = append(result.Changes, change)
	}
	if len(result.Changes) == 0 {
		result.Skipped = append(result.Skipped, "no penalized VPN-like IP interfaces need restoring")
	}
	return result, nil
}

// RestoreTargets enumerates the IP interfaces whose AutomaticMetric should be
// re-enabled. An interface is restored only when all of these hold:
//   - it matches the same VPN-like heuristic that Penalize uses;
//   - it is not the sing-box TUN;
//   - AutomaticMetric is currently Disabled (i.e. metric is manually pinned);
//   - the pinned InterfaceMetric is at or above threshold (default 9999), so we
//     do not clobber an unrelated manual low value the user set themselves.
func RestoreTargets(cfg *config.Config, profile string, snap routediag.Snapshot, threshold int) []RestoreChange {
	if threshold <= 0 {
		threshold = DefaultCompetingMetric
	}
	targets := competingAdapterAliases(cfg, snap)
	if len(targets) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []RestoreChange
	for _, ipif := range snap.IPInterfaces {
		if ipif.AutomaticMetric {
			continue
		}
		if !targetAlias(targets, ipif.InterfaceAlias) {
			continue
		}
		family := normalizedAddressFamily(ipif.AddressFamily)
		if family == "" || ipif.InterfaceIndex <= 0 || ipif.InterfaceMetric < threshold {
			continue
		}
		key := fmt.Sprintf("%d/%s", ipif.InterfaceIndex, family)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, RestoreChange{
			InterfaceAlias:  ipif.InterfaceAlias,
			InterfaceIndex:  ipif.InterfaceIndex,
			AddressFamily:   family,
			OldMetric:       ipif.InterfaceMetric,
			ConnectionState: ipif.ConnectionState,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].InterfaceAlias, out[j].InterfaceAlias) {
			return strings.ToLower(out[i].InterfaceAlias) < strings.ToLower(out[j].InterfaceAlias)
		}
		return out[i].AddressFamily < out[j].AddressFamily
	})
	return out
}

func competingAdapterAliases(cfg *config.Config, snap routediag.Snapshot) []string {
	names := map[string]bool{}
	for _, a := range snap.Adapters {
		if shouldPenalizeAdapter(cfg, a) {
			names[a.Name] = true
		}
	}
	for _, route := range snap.DefaultRoutes {
		if route.InterfaceAlias == "" || looksLikeSingBox(route.InterfaceAlias, cfg) {
			continue
		}
		if vpnLikeAlias(route.InterfaceAlias, snap.Adapters) {
			names[route.InterfaceAlias] = true
		}
	}
	for _, row := range snap.DNS {
		if row.InterfaceAlias == "" || looksLikeSingBox(row.InterfaceAlias, cfg) {
			continue
		}
		if activeVPNLikeAlias(row.InterfaceAlias, snap.Adapters) {
			names[row.InterfaceAlias] = true
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func shouldPenalizeAdapter(cfg *config.Config, a discover.Adapter) bool {
	if a.Name == "" || looksLikeSingBox(a.Name, cfg) || !adapterActive(a) {
		return false
	}
	return vpnLikeAdapter(a) || vpnNameHeuristic(a.Name+" "+a.Description)
}

func adapterActive(a discover.Adapter) bool {
	if a.Up {
		return true
	}
	status := strings.ToLower(strings.TrimSpace(a.Status))
	return status == "up" || status == "connected"
}

func vpnLikeAlias(alias string, adapters []discover.Adapter) bool {
	for _, a := range adapters {
		if sameName(alias, a.Name) {
			return vpnLikeAdapter(a) || vpnNameHeuristic(a.Name+" "+a.Description)
		}
	}
	return vpnNameHeuristic(alias)
}

func activeVPNLikeAlias(alias string, adapters []discover.Adapter) bool {
	for _, a := range adapters {
		if sameName(alias, a.Name) {
			return adapterActive(a) && (vpnLikeAdapter(a) || vpnNameHeuristic(a.Name+" "+a.Description))
		}
	}
	return vpnNameHeuristic(alias)
}

func vpnLikeAdapter(a discover.Adapter) bool {
	switch a.Kind {
	case discover.KindWinTun, discover.KindTAP, discover.KindOpenVPN, discover.KindAnyConnect:
		return true
	default:
		return false
	}
}

func vpnNameHeuristic(s string) bool {
	lower := strings.ToLower(s)
	for _, needle := range []string{
		"tun", "tap", "vpn", "wintun", "wireguard", "openvpn", "anyconnect", "cisco",
		"karing", "v2ray", "xray", "hiddify", "throne", "happ", "amnezia",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func targetAlias(targets []string, alias string) bool {
	for _, target := range targets {
		if sameName(alias, target) {
			return true
		}
	}
	return false
}

func normalizedAddressFamily(family string) string {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "ipv4":
		return "IPv4"
	case "ipv6":
		return "IPv6"
	default:
		return ""
	}
}

func looksLikeSingBox(name string, cfg *config.Config) bool {
	if cfg != nil && cfg.SingBox.TUNInterface != "" && sameName(name, cfg.SingBox.TUNInterface) {
		return true
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "sing-box") || strings.Contains(lower, "singbox")
}

func sameName(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(a, b) ||
		strings.Contains(strings.ToLower(a), strings.ToLower(b)) ||
		strings.Contains(strings.ToLower(b), strings.ToLower(a))
}

// SetInterfaceMetric is the exported entry point for the route arbiter (B49)
// to boost the sing-box TUN's per-family metric (e.g. to 1) so Windows route
// selection prefers it over a competing default route. Thin wrapper over the
// private setNetIPInterfaceMetric. family is "IPv4" / "IPv6".
func SetInterfaceMetric(ctx context.Context, index int, family string, metric int) error {
	return setNetIPInterfaceMetricFn(ctx, index, family, metric)
}

// setNetIPInterfaceMetric drops the per-family interface metric to a fixed
// value via iphlpapi!SetIpInterfaceEntry. Replaces the prior PowerShell
// `Set-NetIPInterface -InterfaceMetric` shell-out so a one-shot Control-tab
// click does not pay PowerShell + .NET runtime startup (~80 ms) on top of
// the actual NDIS write (~1 ms).
//
// ctx is accepted for API symmetry with the seam contract (callers may pass
// a deadline) but unused: the underlying syscall is bounded by the kernel.
func setNetIPInterfaceMetric(ctx context.Context, index int, family string, metric int) error {
	_ = ctx
	if index <= 0 {
		return fmt.Errorf("invalid interface index %d", index)
	}
	fam, ok := addressFamilyWin32(family)
	if !ok {
		return fmt.Errorf("invalid address family %q", family)
	}
	if metric <= 0 {
		return fmt.Errorf("invalid interface metric %d", metric)
	}
	if err := winnet.SetIPInterfaceMetric(fam, uint32(index), uint32(metric), false); err != nil {
		return fmt.Errorf("set interface metric: %w", err)
	}
	return nil
}

// setNetIPInterfaceAutomaticMetric restores the kernel-managed automatic
// metric for one interface/family. Mirror of `Set-NetIPInterface
// -AutomaticMetric Enabled` over native syscall.
func setNetIPInterfaceAutomaticMetric(ctx context.Context, index int, family string) error {
	_ = ctx
	if index <= 0 {
		return fmt.Errorf("invalid interface index %d", index)
	}
	fam, ok := addressFamilyWin32(family)
	if !ok {
		return fmt.Errorf("invalid address family %q", family)
	}
	if err := winnet.SetIPInterfaceMetric(fam, uint32(index), 0, true); err != nil {
		return fmt.Errorf("restore automatic metric: %w", err)
	}
	return nil
}

// addressFamilyWin32 maps the PowerShell-style "IPv4"/"IPv6" string the rest
// of the package uses into the Win32 AF_INET / AF_INET6 constants required
// by iphlpapi APIs. Empty / unknown returns ok=false.
func addressFamilyWin32(family string) (uint16, bool) {
	switch normalizedAddressFamily(family) {
	case "IPv4":
		return 2, true // AF_INET
	case "IPv6":
		return 23, true // AF_INET6
	}
	return 0, false
}
