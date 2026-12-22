package control

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/sysexe"
)

type DisableAdapterTarget struct {
	InterfaceAlias string
	Client         string
	Kind           string
	Status         string
}

type DisableAdaptersResult struct {
	Changes []DisableAdapterTarget
	Skipped []string
}

type EnableAdapterTarget struct {
	InterfaceAlias string
	Client         string
	Kind           string
	Status         string
}

type EnableAdaptersResult struct {
	Changes []EnableAdapterTarget
	Skipped []string
}

var (
	disableNetAdapterFn = disableNetAdapter
	enableNetAdapterFn  = enableNetAdapter
)

func DisableCompetingProxyTUNAdapters(ctx context.Context, cfg *config.Config, profile string) (DisableAdaptersResult, error) {
	snap, err := routediag.LiveSnapshot(ctx, 3*time.Second)
	if err != nil {
		return DisableAdaptersResult{}, err
	}
	targets := ProxyTUNDisableTargets(cfg, profile, snap)
	result := DisableAdaptersResult{Changes: make([]DisableAdapterTarget, 0, len(targets))}
	for _, target := range targets {
		if err := disableNetAdapterFn(ctx, target.InterfaceAlias); err != nil {
			return result, fmt.Errorf("disable adapter %q: %w", target.InterfaceAlias, err)
		}
		result.Changes = append(result.Changes, target)
	}
	if len(result.Changes) == 0 {
		result.Skipped = append(result.Skipped, "no active proxy-client TUN adapters need disabling")
	}
	return result, nil
}

func EnableDisabledProxyTUNAdapters(ctx context.Context, cfg *config.Config, profile string) (EnableAdaptersResult, error) {
	snap, err := routediag.LiveSnapshot(ctx, 3*time.Second)
	if err != nil {
		return EnableAdaptersResult{}, err
	}
	targets := ProxyTUNEnableTargets(cfg, profile, snap)
	result := EnableAdaptersResult{Changes: make([]EnableAdapterTarget, 0, len(targets))}
	for _, target := range targets {
		if err := enableNetAdapterFn(ctx, target.InterfaceAlias); err != nil {
			return result, fmt.Errorf("enable adapter %q: %w", target.InterfaceAlias, err)
		}
		result.Changes = append(result.Changes, target)
	}
	if len(result.Changes) == 0 {
		result.Skipped = append(result.Skipped, "no disabled proxy-client TUN adapters need enabling")
	}
	return result, nil
}

func ProxyTUNDisableTargets(cfg *config.Config, profile string, snap routediag.Snapshot) []DisableAdapterTarget {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	var out []DisableAdapterTarget
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok || spec.Type != config.TypeProxy {
			continue
		}
		kind := config.NormalizeKind(spec.Kind)
		if !clientmeta.ProxyKindMayHaveClientTUN(kind) {
			continue
		}
		for _, a := range snap.Adapters {
			if !adapterActive(a) || looksLikeSingBox(a.Name, cfg) || !looksLikeProxyClientTUN(a, name, spec) {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(a.Name))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, DisableAdapterTarget{
				InterfaceAlias: a.Name,
				Client:         name,
				Kind:           kind,
				Status:         a.Status,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Client, out[j].Client) {
			return strings.ToLower(out[i].Client) < strings.ToLower(out[j].Client)
		}
		return strings.ToLower(out[i].InterfaceAlias) < strings.ToLower(out[j].InterfaceAlias)
	})
	return out
}

func ProxyTUNEnableTargets(cfg *config.Config, profile string, snap routediag.Snapshot) []EnableAdapterTarget {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	var out []EnableAdapterTarget
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok || spec.Type != config.TypeProxy {
			continue
		}
		kind := config.NormalizeKind(spec.Kind)
		if !clientmeta.ProxyKindMayHaveClientTUN(kind) {
			continue
		}
		for _, a := range snap.Adapters {
			if !adapterDisabled(a) || looksLikeSingBox(a.Name, cfg) || !looksLikeProxyClientTUN(a, name, spec) {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(a.Name))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, EnableAdapterTarget{
				InterfaceAlias: a.Name,
				Client:         name,
				Kind:           kind,
				Status:         a.Status,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Client, out[j].Client) {
			return strings.ToLower(out[i].Client) < strings.ToLower(out[j].Client)
		}
		return strings.ToLower(out[i].InterfaceAlias) < strings.ToLower(out[j].InterfaceAlias)
	})
	return out
}

func looksLikeProxyClientTUN(a discover.Adapter, name string, spec config.ClientSpec) bool {
	if a.Kind != discover.KindWinTun && a.Kind != discover.KindTAP {
		lower := strings.ToLower(a.Name + " " + a.Description)
		if !strings.Contains(lower, "tun") && !strings.Contains(lower, "wintun") && !strings.Contains(lower, "tap") {
			return false
		}
	}
	text := strings.ToLower(a.Name + " " + a.Description)
	for _, needle := range clientmeta.TextNeedles(name, spec) {
		if needle != "" && strings.Contains(text, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func adapterDisabled(a discover.Adapter) bool {
	if a.Up {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(a.Status))
	return status == "disabled" || status == "отключен" || status == "отключено"
}

func disableNetAdapter(ctx context.Context, alias string) error {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return fmt.Errorf("empty adapter alias")
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	script := fmt.Sprintf(
		"$a = Get-NetAdapter -Name '%s' -ErrorAction Stop; if ($a.Status -ne 'Disabled') { $a | Disable-NetAdapter -Confirm:$false -ErrorAction Stop }",
		psquote.Escape(alias))
	cmd := exec.CommandContext(cctx, sysexe.Path("powershell"), "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := boundedexec.CombinedOutput(cctx, cmd)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func enableNetAdapter(ctx context.Context, alias string) error {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return fmt.Errorf("empty adapter alias")
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	script := fmt.Sprintf(
		"$a = Get-NetAdapter -Name '%s' -ErrorAction Stop; if ($a.Status -eq 'Disabled') { $a | Enable-NetAdapter -Confirm:$false -ErrorAction Stop }",
		psquote.Escape(alias))
	cmd := exec.CommandContext(cctx, sysexe.Path("powershell"), "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := boundedexec.CombinedOutput(cctx, cmd)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

// DisableAdapterByAlias is the exported entry point for the route arbiter
// (B49) to hold a rogue competing TUN Disabled. Thin wrapper over the private
// disableNetAdapter so callers outside this package don't need a cyclic import
// of control internals. Idempotent: a no-op if the adapter is already Disabled.
func DisableAdapterByAlias(ctx context.Context, alias string) error {
	return disableNetAdapter(ctx, alias)
}

// EnableAdapterByAlias re-enables an adapter the arbiter previously Disabled
// (on shutdown / profile switch). Idempotent: a no-op if already enabled.
func EnableAdapterByAlias(ctx context.Context, alias string) error {
	return enableNetAdapter(ctx, alias)
}
