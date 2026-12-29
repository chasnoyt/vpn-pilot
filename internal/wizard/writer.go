package wizard

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"singbox-watchdog/internal/config"
)

// Save renders cfg to `path`, backing up the existing file first (if any) as
// `<path>.bak.<timestamp>`. Returns the backup path ("" when no pre-existing
// file was overwritten) so the post-save screen can show it.
//
// The write is atomic-ish: the rendered bytes go to a tempfile in the same
// directory, then os.Rename swaps it in. On error after the backup has been
// written, the backup stays — explicitly; it's the user's recovery path.
//
// Backup retention: after a successful write, all sibling `<base>.bak.*`
// files except the just-created one are deleted. Each save captures the
// prior config exactly, so older backups become redundant chain-by-chain.
// Pruning is best-effort — failures (file locked, permission denied) do
// not fail the save.
func Save(cfg *config.Config, path string) (backupPath string, err error) {
	rendered, err := Render(cfg)
	if err != nil {
		return "", err
	}
	if _, statErr := os.Stat(path); statErr == nil {
		ts := time.Now().Format("2006-01-02-15-04-05")
		backupPath = path + ".bak." + ts
		if err := copyFile(path, backupPath); err != nil {
			return "", fmt.Errorf("backup: %w", err)
		}
	}
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".config.yaml.tmp.*")
	if err != nil {
		return backupPath, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(rendered); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return backupPath, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return backupPath, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return backupPath, err
	}
	// Main write succeeded. Prune older backups so only the just-created
	// one survives. Skipped when no backup was created (fresh save).
	if backupPath != "" {
		pruneOldBackups(path, backupPath)
	}
	return backupPath, nil
}

// pruneOldBackups removes sibling `<base>.bak.*` files in the same
// directory as configPath, except the path provided in keep. Best-effort:
// any read or remove error is silently ignored — the freshly-written
// config and its just-created backup are intact regardless.
func pruneOldBackups(configPath, keep string) {
	dir := filepath.Dir(configPath)
	if dir == "" {
		dir = "."
	}
	base := filepath.Base(configPath)
	prefix := base + ".bak."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	keepBase := filepath.Base(keep)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == keepBase {
			continue
		}
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// Render produces a deterministic YAML representation of cfg with canonical
// section comments. Only populated ClientSpec fields are emitted so the file
// stays readable. Map keys (clients, profiles) are sorted for stable diff.
func Render(cfg *config.Config) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("# VPN routing supervisor config. Edit in place or via [w] in the TUI.\n")
	b.WriteString("# A backup is written to <this file>.bak.<timestamp> before every save.\n\n")

	if cfg.SchemaVersion > 0 {
		fmt.Fprintf(&b, "version: %d\n\n", cfg.SchemaVersion)
	}

	writeSingBox(&b, cfg)

	if len(cfg.Clients) > 0 {
		b.WriteString("\n")
		writeClients(&b, cfg)
	}

	if len(cfg.Profiles) > 0 {
		b.WriteString("\n")
		writeProfiles(&b, cfg)
	}

	if cfg.DefaultProfile != "" {
		b.WriteString("\n")
		fmt.Fprintf(&b, "default_profile: %s\n", yamlScalar(cfg.DefaultProfile))
	}

	if len(cfg.AccessGroups) > 0 {
		b.WriteString("\n")
		writeAccessGroups(&b, cfg.AccessGroups)
	}

	if !cfg.Routing.IsZero() {
		b.WriteString("\n")
		writeRouting(&b, cfg.Routing)
	}
	if !cfg.DNS.IsZero() || cfg.DNS.ForceSystemResolver {
		b.WriteString("\n")
		writeDNS(&b, cfg.DNS)
	}
	if !cfg.Probes.IsZero() {
		b.WriteString("\n")
		writeProbes(&b, cfg.Probes)
	}
	if !cfg.Security.IsZero() {
		b.WriteString("\n")
		writeSecurity(&b, cfg.Security)
	}
	if !cfg.Egress.IsZero() {
		b.WriteString("\n")
		writeEgress(&b, cfg.Egress)
	}

	b.WriteString("\n")
	writeSupervisor(&b, cfg)

	b.WriteString("\n")
	writeLogging(&b, cfg)

	if cfg.ClashAPI.Enabled != nil || cfg.ClashAPI.URL != "" || cfg.ClashAPI.Secret != "" {
		b.WriteString("\n")
		writeClashAPI(&b, cfg)
	}
	if !cfg.NRPT.IsZero() {
		b.WriteString("\nnrpt:\n  rules:\n")
		for _, r := range cfg.NRPT.Rules {
			fmt.Fprintf(&b, "    - namespace: %s\n", yamlScalar(r.Namespace))
			writeNestedStringList(&b, "      name_servers", r.NameServers)
			if r.Client != "" {
				fmt.Fprintf(&b, "      client: %s\n", yamlScalar(r.Client))
				writeNestedStringList(&b, "      client_name_servers", r.ClientNameServers)
			}
		}
	}
	if len(cfg.HostFallback.Names) > 0 {
		b.WriteString("\nhost_fallback:\n")
		writeStringList(&b, "  names", cfg.HostFallback.Names)
	}
	if l := cfg.LeakWatch; len(l.KnownBypass) > 0 || l.RedirectSystemProxy != nil || l.Enforce != nil || l.DesktopNotifications != nil {
		b.WriteString("\nleakwatch:\n")
		if l.RedirectSystemProxy != nil {
			fmt.Fprintf(&b, "  redirect_system_proxy: %t\n", *l.RedirectSystemProxy)
		}
		if l.Enforce != nil {
			fmt.Fprintf(&b, "  enforce: %t\n", *l.Enforce)
		}
		if l.DesktopNotifications != nil {
			fmt.Fprintf(&b, "  desktop_notifications: %t\n", *l.DesktopNotifications)
		}
		if len(l.KnownBypass) > 0 {
			b.WriteString("  known_bypass:\n")
			for _, entry := range l.KnownBypass {
				fmt.Fprintf(&b, "    - process: %s\n      note: %s\n", yamlScalar(entry.Process), yamlScalar(entry.Note))
			}
		}
	}

	if eb := cfg.EgressBridge; eb.Enabled || eb.Listen != "" || eb.Upstream != "" ||
		eb.HoldTimeout != 0 || eb.Fallback != "" {
		b.WriteString("\n")
		writeEgressBridge(&b, eb)
	}

	return b.Bytes(), nil
}

func writeSingBox(b *bytes.Buffer, cfg *config.Config) {
	b.WriteString("singbox:\n")
	fmt.Fprintf(b, "  path: %s\n", yamlScalar(cfg.SingBox.Path))
	if cfg.SingBox.ConfigMode != "" {
		fmt.Fprintf(b, "  config_mode: %s\n", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.EffectivePath != "" {
		fmt.Fprintf(b, "  effective_path: %s\n", yamlScalar(cfg.SingBox.EffectivePath))
	}
	if cfg.SingBox.Config != "" {
		fmt.Fprintf(b, "  config: %s\n", yamlScalar(cfg.SingBox.Config))
	}
	if cfg.SingBox.TUNInterface != "" {
		fmt.Fprintf(b, "  tun_interface: %s\n", yamlScalar(cfg.SingBox.TUNInterface))
	}
	if cfg.SingBox.TUNStrictRoute != nil {
		fmt.Fprintf(b, "  tun_strict_route: %t\n", *cfg.SingBox.TUNStrictRoute)
	}
	if cfg.SingBox.TUNRouteAddress != nil {
		writeStringList(b, "  tun_route_address", cfg.SingBox.TUNRouteAddress)
	}
	if cfg.SingBox.ProfileSwitch == config.ProfileSwitchHot {
		fmt.Fprintf(b, "  profile_switch: %s\n", cfg.SingBox.ProfileSwitch)
	}
	if cfg.SingBox.TUNStack != "" {
		fmt.Fprintf(b, "  tun_stack: %s\n", cfg.SingBox.TUNStack)
	}
	if len(cfg.SingBox.TUNRouteExcludeAddress) > 0 {
		writeStringList(b, "  tun_route_exclude_address", cfg.SingBox.TUNRouteExcludeAddress)
	}
	if len(cfg.SingBox.AdminBypassHosts) > 0 {
		writeStringList(b, "  admin_bypass_hosts", cfg.SingBox.AdminBypassHosts)
	}
	if cfg.SingBox.Cleanup != "" {
		fmt.Fprintf(b, "  cleanup: %s\n", cfg.SingBox.Cleanup)
	}
	if cfg.SingBox.LogLevel != "" {
		fmt.Fprintf(b, "  log_level: %s\n", cfg.SingBox.LogLevel)
	}
	if cfg.SingBox.PacketLogPolicy != "" {
		fmt.Fprintf(b, "  packet_log_policy: %s\n", cfg.SingBox.PacketLogPolicy)
	}
	if cfg.SingBox.DNSLogPolicy != "" {
		fmt.Fprintf(b, "  dns_log_policy: %s\n", cfg.SingBox.DNSLogPolicy)
	}
	if len(cfg.SingBox.TUNAdapters) > 0 {
		// Deprecated plural slot kept around only so legacy configs survive a
		// wizard round-trip. Generator + cleanup never read it.
		b.WriteString("  tun_adapters:\n")
		for _, a := range cfg.SingBox.TUNAdapters {
			fmt.Fprintf(b, "    - %s\n", yamlScalar(a))
		}
	}
	if !cfg.SingBox.Overrides.IsZero() {
		writeOverrides(b, cfg.SingBox.Overrides)
	}
}

func writeStringList(b *bytes.Buffer, key string, values []string) {
	if len(values) == 0 {
		fmt.Fprintf(b, "%s: []\n", key)
		return
	}
	fmt.Fprintf(b, "%s:\n", key)
	for _, v := range values {
		fmt.Fprintf(b, "    - %s\n", yamlScalar(v))
	}
}

func writeOverrides(b *bytes.Buffer, ov config.Overrides) {
	b.WriteString("  overrides:\n")
	writeRawList(b, "    extra_inbounds", ov.ExtraInbounds)
	writeRawList(b, "    extra_outbounds", ov.ExtraOutbounds)
	writeRawList(b, "    extra_route_rules", ov.ExtraRouteRules)
	writeRawList(b, "    extra_dns_rules", ov.ExtraDNSRules)
	if len(ov.Patches) > 0 {
		b.WriteString("    patches:\n")
		for _, p := range ov.Patches {
			patch := map[string]any{"op": p.Op, "path": p.Path}
			if p.Value != nil {
				patch["value"] = p.Value
			}
			fmt.Fprintf(b, "      - %s\n", yamlInlineMap(patch))
		}
	}
}

func writeRawList(b *bytes.Buffer, key string, items []map[string]any) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "%s:\n", key)
	for _, item := range items {
		raw, _ := yaml.Marshal(item)
		// Inline-flow each map on a single line where possible; otherwise
		// emit it as a nested block. Most overrides are short objects so
		// the flow form keeps the file readable.
		v := strings.TrimRight(string(raw), "\n")
		if !strings.Contains(v, "\n") {
			fmt.Fprintf(b, "      - %s\n", v)
			continue
		}
		// Nested block.
		b.WriteString("      -\n")
		for _, line := range strings.Split(v, "\n") {
			fmt.Fprintf(b, "        %s\n", line)
		}
	}
}

func writeClients(b *bytes.Buffer, cfg *config.Config) {
	b.WriteString("# One entry per VPN client. sing-box owns routing; clients supply adapter/port underlays.\n")
	b.WriteString("# run_by: user (you hold GUI), cli (supervisor invokes CLI), master (supervisor runs binary).\n")
	b.WriteString("# type is load-bearing: tunnel -> adapter, proxy -> local port. kind is diagnostic only.\n")
	b.WriteString("clients:\n")
	for _, name := range sortedKeys(cfg.Clients) {
		spec := cfg.Clients[name]
		fmt.Fprintf(b, "  %s:\n", yamlScalar(name))
		writeClientSpec(b, spec)
	}
}

func writeClientSpec(b *bytes.Buffer, spec config.ClientSpec) {
	if spec.RunBy != "" {
		fmt.Fprintf(b, "    run_by: %s\n", spec.RunBy)
	}
	if spec.Type != "" {
		fmt.Fprintf(b, "    type: %s\n", spec.Type)
	}
	if spec.Kind != "" {
		fmt.Fprintf(b, "    kind: %s\n", spec.Kind)
	}
	if spec.Color != "" {
		fmt.Fprintf(b, "    color: %s\n", spec.Color)
	}
	if spec.Path != "" {
		fmt.Fprintf(b, "    path: %s\n", yamlScalar(spec.Path))
	}
	if len(spec.Args) > 0 {
		b.WriteString("    args:\n")
		for _, a := range spec.Args {
			fmt.Fprintf(b, "      - %s\n", yamlScalar(a))
		}
	}
	if spec.Adapter != "" {
		fmt.Fprintf(b, "    adapter: %s\n", yamlScalar(spec.Adapter))
	}
	if spec.Port != 0 {
		fmt.Fprintf(b, "    port: %d\n", spec.Port)
	}
	if len(spec.SiblingPorts) > 0 {
		b.WriteString("    sibling_ports:\n")
		for _, port := range spec.SiblingPorts {
			fmt.Fprintf(b, "      - %d\n", port)
		}
	}
	if !spec.OnDown.IsZero() {
		fmt.Fprintf(b, "    on_down:\n      outbound: %s\n", yamlScalar(spec.OnDown.Outbound))
		if spec.OnDown.DNS != "" {
			fmt.Fprintf(b, "      dns: %s\n", yamlScalar(spec.OnDown.DNS))
		}
	}
	if spec.Stop != "" {
		fmt.Fprintf(b, "    stop: %s\n", spec.Stop)
	}
	if spec.ShutdownTimeout != 0 {
		fmt.Fprintf(b, "    shutdown_timeout: %s\n", formatDuration(spec.ShutdownTimeout))
	}
	if spec.CLI != "" {
		fmt.Fprintf(b, "    cli: %s\n", yamlScalar(spec.CLI))
	}
	if len(spec.ConnectArgs) > 0 {
		b.WriteString("    connect_args:\n")
		for _, a := range spec.ConnectArgs {
			fmt.Fprintf(b, "      - %s\n", yamlScalar(a))
		}
	}
	if len(spec.DisconnectArgs) > 0 {
		b.WriteString("    disconnect_args:\n")
		for _, a := range spec.DisconnectArgs {
			fmt.Fprintf(b, "      - %s\n", yamlScalar(a))
		}
	}
	if len(spec.ReconnectArgs) > 0 {
		b.WriteString("    reconnect_args:\n")
		for _, a := range spec.ReconnectArgs {
			fmt.Fprintf(b, "      - %s\n", yamlScalar(a))
		}
	}
	if spec.Profile != "" {
		fmt.Fprintf(b, "    profile: %s\n", yamlScalar(spec.Profile))
	}
	if spec.AdapterWatcher {
		b.WriteString("    adapter_watcher: true\n")
	}
	if spec.WaitForUp != 0 {
		fmt.Fprintf(b, "    wait_for_up: %s\n", formatDuration(spec.WaitForUp))
	}
	if spec.Hint != "" {
		fmt.Fprintf(b, "    hint: %s\n", yamlScalar(spec.Hint))
	}
}

func writeRouting(b *bytes.Buffer, r config.Routing) {
	b.WriteString("routing:\n")
	if r.AutoBootstrap {
		b.WriteString("  auto_bootstrap: true\n")
	}
	if r.AutoProcessBypass != nil {
		fmt.Fprintf(b, "  auto_process_bypass: %t\n", *r.AutoProcessBypass)
	}
	if r.Default != "" {
		fmt.Fprintf(b, "  default: %s\n", yamlScalar(r.Default))
	}
	// Only the non-default verdict is persisted: `pass` is what applyDefaults
	// fills in for every auto-mode config, so writing it back would add a line
	// to every file for no information. Dropping `block`, on the other hand,
	// would silently turn fail-closed routing off on the next auto-save.
	if r.OnClientDown == config.OnClientDownBlock {
		fmt.Fprintf(b, "  on_client_down: %s\n", yamlScalar(r.OnClientDown))
	}
	if len(r.Rules) == 0 {
		return
	}
	b.WriteString("  rules:\n")
	for _, rule := range r.Rules {
		fmt.Fprintf(b, "    - match: %s\n", yamlInlineMap(routeMatchMap(rule.Match)))
		fmt.Fprintf(b, "      outbound: %s\n", yamlScalar(rule.Outbound))
		if rule.Killswitch {
			b.WriteString("      killswitch: true\n")
		}
	}
}

func writeAccessGroups(b *bytes.Buffer, groups map[string]config.AccessGroup) {
	b.WriteString("access_groups:\n")
	for _, name := range sortedKeys(groups) {
		group := groups[name]
		fmt.Fprintf(b, "  %s:\n", yamlScalar(name))
		if group.Via != "" {
			fmt.Fprintf(b, "    via: %s\n", yamlScalar(group.Via))
		}
		if group.Default {
			b.WriteString("    default: true\n")
		}
		writeAccessGroupStringList(b, "    domains", group.Domains)
		writeAccessGroupStringList(b, "    ip_cidrs", group.IPCidrs)
		if len(group.DNS.Servers) > 0 {
			b.WriteString("    dns:\n")
			writeAccessGroupStringList(b, "      servers", group.DNS.Servers)
		}
	}
}

func writeAccessGroupStringList(b *bytes.Buffer, key string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "%s:\n", key)
	for _, item := range items {
		fmt.Fprintf(b, "%s  - %s\n", key[:len(key)-len(strings.TrimLeft(key, " "))], yamlScalar(item))
	}
}

func routeMatchMap(m config.RouteMatch) map[string]any {
	out := make(map[string]any)
	if len(m.DomainSuffix) > 0 {
		out["domain_suffix"] = stringSliceAny(m.DomainSuffix)
	}
	if len(m.IPCidr) > 0 {
		out["ip_cidr"] = stringSliceAny(m.IPCidr)
	}
	if len(m.GeoIP) > 0 {
		out["geoip"] = stringSliceAny(m.GeoIP)
	}
	if len(m.ProcessName) > 0 {
		out["process_name"] = stringSliceAny(m.ProcessName)
	}
	if len(m.Network) > 0 {
		out["network"] = m.Network
	}
	if len(m.Port) > 0 {
		out["port"] = m.Port
	}
	if len(m.PortRange) > 0 {
		out["port_range"] = m.PortRange
	}
	if len(m.RuleSet) > 0 {
		out["rule_set"] = m.RuleSet
	}
	return out
}

func stringSliceAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// yamlInlineMap renders m as a single-line YAML flow mapping (e.g.
// `{ domain_suffix: [".corp.example.com"], ip_cidr: ["10.0.0.0/8"] }`).
// Keys are sorted for determinism; nested sequences / mappings inherit the
// flow style so the whole value stays on one line.
func yamlInlineMap(m map[string]any) string {
	if len(m) == 0 {
		return "{}"
	}
	node := &yaml.Node{Kind: yaml.MappingNode, Style: yaml.FlowStyle}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kn := &yaml.Node{Kind: yaml.ScalarNode, Value: k}
		vn := &yaml.Node{}
		if err := vn.Encode(m[k]); err != nil {
			return "{}"
		}
		forceFlowStyle(vn)
		node.Content = append(node.Content, kn, vn)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(node); err != nil {
		enc.Close()
		return "{}"
	}
	enc.Close()
	return strings.TrimRight(buf.String(), "\n")
}

// yamlInlineSlice renders s as a single-line YAML flow sequence
// (e.g. `[".corp.example.com", ".other.example.com"]`). Used inside flow
// mappings that already own the enclosing `{ ... }`.
func yamlInlineSlice(s []any) string {
	if len(s) == 0 {
		return "[]"
	}
	node := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
	for _, v := range s {
		vn := &yaml.Node{}
		if err := vn.Encode(v); err != nil {
			return "[]"
		}
		forceFlowStyle(vn)
		node.Content = append(node.Content, vn)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(node); err != nil {
		enc.Close()
		return "[]"
	}
	enc.Close()
	return strings.TrimRight(buf.String(), "\n")
}

// forceFlowStyle recursively sets FlowStyle on sequence/mapping nodes so a
// root flow mapping does not revert to block form on its nested values.
func forceFlowStyle(n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode {
		n.Style = yaml.FlowStyle
	}
	for _, c := range n.Content {
		forceFlowStyle(c)
	}
}

func writeDNS(b *bytes.Buffer, d config.DNS) {
	b.WriteString("dns:\n")
	if d.ForceSystemResolver {
		b.WriteString("  force_system_resolver: true\n")
	}
	if len(d.Servers) > 0 {
		b.WriteString("  servers:\n")
		for _, s := range d.Servers {
			parts := []string{
				fmt.Sprintf("tag: %s", yamlScalar(s.Tag)),
				fmt.Sprintf("address: %s", yamlScalar(s.Address)),
			}
			if s.Detour != "" {
				parts = append(parts, fmt.Sprintf("via: %s", yamlScalar(yamlDNSVia(s.Detour))))
			}
			fmt.Fprintf(b, "    - { %s }\n", strings.Join(parts, ", "))
		}
	}
	if len(d.Rules) > 0 {
		b.WriteString("  rules:\n")
		for _, r := range d.Rules {
			parts := []string{}
			if len(r.DomainSuffix) > 0 {
				parts = append(parts, fmt.Sprintf("domain_suffix: %s", yamlInlineSlice(stringSliceAny(r.DomainSuffix))))
			}
			parts = append(parts, fmt.Sprintf("server: %s", yamlScalar(r.Server)))
			fmt.Fprintf(b, "    - { %s }\n", strings.Join(parts, ", "))
		}
	}
}

func yamlDNSVia(ref string) string {
	ref = strings.TrimSpace(ref)
	if strings.HasPrefix(ref, "via:") {
		return strings.TrimSpace(strings.TrimPrefix(ref, "via:"))
	}
	return ref
}

func writeProbes(b *bytes.Buffer, p config.Probes) {
	b.WriteString("probes:\n")
	if p.Enabled {
		b.WriteString("  enabled: true\n")
	}
	if p.Level != "" {
		fmt.Fprintf(b, "  level: %s\n", p.Level)
	}
	if p.DiscoverFromVPNConfigs {
		b.WriteString("  discover_from_vpn_configs: true\n")
	}
	if p.Interval != 0 {
		fmt.Fprintf(b, "  interval: %s\n", formatDuration(p.Interval))
	}
	if p.Timeout != 0 {
		fmt.Fprintf(b, "  timeout: %s\n", formatDuration(p.Timeout))
	}
	if !p.Access.IsZero() {
		b.WriteString("  access:\n")
		if p.Access.PublicInternet {
			b.WriteString("    public_internet: true\n")
		}
		c := p.Access.Corporate
		if !c.IsZero() {
			b.WriteString("    corporate:\n")
			if c.Enabled {
				b.WriteString("      enabled: true\n")
			}
			writeNestedStringList(b, "      domains", c.Domains)
			writeNestedStringList(b, "      urls", c.URLs)
			writeNestedStringList(b, "      ips", c.IPs)
		}
	}
}

func writeSecurity(b *bytes.Buffer, s config.Security) {
	b.WriteString("security:\n")
	a := s.EgressAudit
	if a.IsZero() {
		return
	}
	b.WriteString("  egress_audit:\n")
	if a.Enabled {
		b.WriteString("    enabled: true\n")
	} else {
		b.WriteString("    enabled: false\n")
	}
	if a.Mode != "" {
		fmt.Fprintf(b, "    mode: %s\n", a.Mode)
	}
	if a.Interval != 0 {
		fmt.Fprintf(b, "    interval: %s\n", formatDuration(a.Interval))
	}
	if a.Timeout != 0 {
		fmt.Fprintf(b, "    timeout: %s\n", formatDuration(a.Timeout))
	}
	if len(a.Clients) > 0 {
		b.WriteString("    clients:\n")
		for _, name := range sortedKeys(a.Clients) {
			policy := a.Clients[name]
			fmt.Fprintf(b, "      %s:\n", yamlScalar(name))
			if len(policy.Allow) > 0 {
				b.WriteString("        allow:\n")
				for _, ep := range policy.Allow {
					fmt.Fprintf(b, "          - { address: %s, port: %d }\n", yamlScalar(ep.Address), ep.Port)
				}
			}
		}
	}
}

func writeNestedStringList(b *bytes.Buffer, key string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "%s:\n", key)
	for _, item := range items {
		fmt.Fprintf(b, "        - %s\n", yamlScalar(item))
	}
}

func writeProfiles(b *bytes.Buffer, cfg *config.Config) {
	b.WriteString("profiles:\n")
	for _, name := range sortedKeys(cfg.Profiles) {
		members := cfg.Profiles[name]
		fmt.Fprintf(b, "  %s: %s\n", yamlScalar(name), yamlInlineSlice(stringSliceAny(members)))
	}
}

func writeSupervisor(b *bytes.Buffer, cfg *config.Config) {
	b.WriteString("supervisor:\n")
	if mode := cfg.Supervisor.AdapterWatchMode; mode != "" && mode != config.AdapterWatchModeAuto {
		fmt.Fprintf(b, "  adapter_watch_mode: %s\n", mode)
	}
	if extra := cfg.Supervisor.TUNGuard.ExtraAdapters; len(extra) > 0 {
		b.WriteString("  tun_guard:\n")
		writeAccessGroupStringList(b, "    extra_adapters", extra)
	}
	if cfg.Supervisor.FixedClients {
		b.WriteString("  fixed_clients: true\n")
	}
	fmt.Fprintf(b, "  shutdown_timeout: %s\n", formatDuration(cfg.Supervisor.ShutdownTimeout))
	fmt.Fprintf(b, "  max_restarts: %d\n", cfg.Supervisor.MaxRestarts)
	fmt.Fprintf(b, "  restart_window: %s\n", formatDuration(cfg.Supervisor.RestartWindow))
	if v := cfg.Supervisor.FrozenRetryMax; v != 0 && v != config.DefaultFrozenRetryMax {
		fmt.Fprintf(b, "  frozen_retry_max: %s\n", formatDuration(v))
	}
	if cfg.Supervisor.RouteArbitration != "" {
		fmt.Fprintf(b, "  route_arbitration: %s\n", cfg.Supervisor.RouteArbitration)
	}
	if cfg.Supervisor.AutoStopOnRouteConflict {
		b.WriteString("  auto_stop_on_route_conflict: true\n")
	}
	if cfg.Supervisor.OfflineGate != "" {
		fmt.Fprintf(b, "  offline_gate: %s\n", cfg.Supervisor.OfflineGate)
	}
	if v := cfg.Supervisor.TunnelRecovery; v != "" && v != config.TunnelRecoveryReconnect {
		fmt.Fprintf(b, "  tunnel_recovery: %s\n", v)
	}
	if v := cfg.Supervisor.TunnelCheckInterval; v != 0 && v != config.DefaultTunnelCheckInterval {
		fmt.Fprintf(b, "  tunnel_check_interval: %s\n", formatDuration(v))
	}
}

func writeLogging(b *bytes.Buffer, cfg *config.Config) {
	b.WriteString("logging:\n")
	fmt.Fprintf(b, "  file: %s\n", yamlScalar(cfg.Logging.File))
	fmt.Fprintf(b, "  max_size_mb: %d\n", cfg.Logging.MaxSizeMB)
	fmt.Fprintf(b, "  max_backups: %d\n", cfg.Logging.MaxBackups)
}

func writeEgress(b *bytes.Buffer, e config.Egress) {
	b.WriteString("egress:\n")
	if e.Enabled {
		b.WriteString("  enabled: true\n")
	} else {
		b.WriteString("  enabled: false\n")
	}
	if e.Interval != 0 {
		fmt.Fprintf(b, "  interval: %s\n", formatDuration(e.Interval))
	}
	if e.Timeout != 0 {
		fmt.Fprintf(b, "  timeout: %s\n", formatDuration(e.Timeout))
	}
	if e.IPv6LeakCheck {
		b.WriteString("  ipv6_leak_check: true\n")
	} else {
		b.WriteString("  ipv6_leak_check: false\n")
	}
	if e.PrimaryURL != "" {
		fmt.Fprintf(b, "  primary_url: %s\n", yamlScalar(e.PrimaryURL))
	}
	if e.V6URL != "" {
		fmt.Fprintf(b, "  v6_url: %s\n", yamlScalar(e.V6URL))
	}
	writeEgressExpect(b, e.ExpectByProfile)
	writeEgressDirect(b, e.Direct)
}

// writeEgressExpect serialises the per-profile expected exit geo (QW4). It was
// missing here, so a save silently dropped every expectation the user had
// written and the geo-mismatch alert went quiet with it.
func writeEgressExpect(b *bytes.Buffer, expect map[string]config.EgressExpect) {
	if len(expect) == 0 {
		return
	}
	b.WriteString("  expect_by_profile:\n")
	for _, name := range sortedKeys(expect) {
		e := expect[name]
		fmt.Fprintf(b, "    %s:\n", yamlScalar(name))
		if e.Country != "" {
			fmt.Fprintf(b, "      country: %s\n", yamlScalar(e.Country))
		}
		if e.ASN != "" {
			fmt.Fprintf(b, "      asn: %s\n", yamlScalar(e.ASN))
		}
	}
}

// writeEgressDirect serialises the direct-egress canary. Dropping it on save
// was not cosmetic: the canary is the only probe that dials plain TCP past the
// proxy, so a config that lost the block stopped observing the whole "an app
// ignores the proxy / the underlay is dead" class without saying a word (B135).
func writeEgressDirect(b *bytes.Buffer, d config.EgressDirect) {
	if d.IsZero() {
		return
	}
	b.WriteString("  direct:\n")
	fmt.Fprintf(b, "    enabled: %t\n", d.Enabled)
	if d.Host != "" {
		fmt.Fprintf(b, "    host: %s\n", yamlScalar(d.Host))
	}
	if d.Timeout != 0 {
		fmt.Fprintf(b, "    timeout: %s\n", formatDuration(d.Timeout))
	}
	if d.Interval != 0 {
		fmt.Fprintf(b, "    interval: %s\n", formatDuration(d.Interval))
	}
}

func writeClashAPI(b *bytes.Buffer, cfg *config.Config) {
	b.WriteString("clash_api:\n")
	enabled := cfg.ClashAPI.IsEnabled()
	fmt.Fprintf(b, "  enabled: %t\n", enabled)
	fmt.Fprintf(b, "  url: %s\n", yamlScalar(cfg.ClashAPI.URL))
	fmt.Fprintf(b, "  secret: %s\n", yamlScalar(cfg.ClashAPI.Secret))
}

func writeEgressBridge(b *bytes.Buffer, e config.EgressBridge) {
	b.WriteString("egress_bridge:\n")
	fmt.Fprintf(b, "  enabled: %t\n", e.Enabled)
	if e.Listen != "" {
		fmt.Fprintf(b, "  listen: %s\n", yamlScalar(e.Listen))
	}
	if e.Upstream != "" {
		fmt.Fprintf(b, "  upstream: %s\n", yamlScalar(e.Upstream))
	}
	if e.HoldTimeout != 0 {
		fmt.Fprintf(b, "  hold_timeout: %s\n", formatDuration(e.HoldTimeout))
	}
	if e.Fallback != "" {
		fmt.Fprintf(b, "  fallback: %s\n", yamlScalar(e.Fallback))
	}
	if len(e.AllowFrom) > 0 {
		b.WriteString("  allow_from:\n")
		for _, cidr := range e.AllowFrom {
			fmt.Fprintf(b, "    - %s\n", yamlScalar(cidr))
		}
	}
	writeStandby(b, e.Standby)
}

// writeStandby serialises the standby front. Losing it on save is not a
// cosmetic omission: the standby is the durable half of the proxy contract a
// consumer points HTTP(S)_PROXY at, so a config that came back without it
// would leave that address unserved the next time its owner died. Same class
// as the dropped egress.direct block (B135).
func writeStandby(b *bytes.Buffer, s config.Standby) {
	if !s.IsEnabled() && strings.TrimSpace(s.OwnerBeacon) == "" &&
		s.ProbeInterval == 0 && s.HandbackAfter == 0 {
		return
	}
	b.WriteString("  standby:\n")
	if s.Listen != "" {
		fmt.Fprintf(b, "    listen: %s\n", yamlScalar(s.Listen))
	}
	if s.OwnerBeacon != "" {
		fmt.Fprintf(b, "    owner_beacon: %s\n", yamlScalar(s.OwnerBeacon))
	}
	if s.ProbeInterval != 0 {
		fmt.Fprintf(b, "    probe_interval: %s\n", formatDuration(s.ProbeInterval))
	}
	if s.HandbackAfter != 0 {
		fmt.Fprintf(b, "    handback_after: %d\n", s.HandbackAfter)
	}
}

// yamlScalar quotes s using yaml.v3's own rules so any scalar round-trips
// safely (paths with ":", messages with embedded quotes, etc.). Falls back
// to Go-literal quoting if yaml emitted a multi-line form (unlikely for our
// short strings).
func yamlScalar(s string) string {
	out, err := yaml.Marshal(s)
	if err != nil {
		return fmt.Sprintf("%q", s)
	}
	trimmed := strings.TrimRight(string(out), "\n")
	if strings.Contains(trimmed, "\n") {
		return fmt.Sprintf("%q", s)
	}
	return trimmed
}

// formatDuration prints a time.Duration in the compact form users expect in
// the YAML ("15s", "5m", "1m30s"). Zero durations are emitted as "0s" by
// callers that want to preserve the field; callers that want to suppress
// zero values test != 0 before calling.
func formatDuration(d time.Duration) string {
	if d == 0 {
		return "0s"
	}
	// time.Duration.String already does a decent job; strip a trailing
	// "0s" on minute/hour-round durations so "5m0s" becomes "5m".
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
