// snapshot-tool — capture the network-relevant OS state in one shot.
//
// During the 2026-05-27 session I (the agent) ran 20+ PowerShell
// commands one-by-one to reconstruct "what does the system look like
// right now": adapters, DNS lists, NRPT, routes, proxy settings,
// sing-box-tun status, OpenVPN/Cisco/Karing processes. Each repeated
// for "before vs after" comparisons.
//
// This tool collects all of it in one go and prints either a
// human-readable digest or a structured JSON suitable for diffing two
// snapshots (baseline vs. after-fix). Designed so any future
// investigation starts from "snapshot-tool > baseline.json" before
// touching anything.
//
// Why it exists: see CLAUDE.md "Auto-recovery principle" precondition #1
// — detection MUST be validated by baseline-vs-current measurement.
// Manual recombination of 20 PS calls into a mental model is where I
// lost most of the day.
//
// Usage:
//
//	bin/snapshot-tool.exe                 # text digest to stdout
//	bin/snapshot-tool.exe -format json    # structured output
//	bin/snapshot-tool.exe -output baseline.json -format json
//	bin/snapshot-tool.exe -diff baseline.json    # what changed since baseline
//	bin/snapshot-tool.exe -targets 198.51.100.7  # also trace a VPN headend's route
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

type adapterInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Status      string   `json:"status"`
	AdminStatus string   `json:"admin_status"`
	IfIndex     int      `json:"if_index"`
	DNSv4       []string `json:"dns_v4"`
	IPv4        []string `json:"ipv4"`
}

type nrptRule struct {
	Namespace   []string `json:"namespace"`
	NameServers []string `json:"name_servers"`
}

type routeRow struct {
	Destination    string `json:"destination"`
	NextHop        string `json:"next_hop"`
	InterfaceAlias string `json:"interface_alias"`
	RouteMetric    int    `json:"route_metric"`
	InterfaceMetric int   `json:"interface_metric"`
}

type processInfo struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
}

type snapshot struct {
	At              time.Time     `json:"at"`
	Adapters        []adapterInfo `json:"adapters"`
	NRPTRules       []nrptRule    `json:"nrpt_rules"`
	ProxyEnable     bool          `json:"proxy_enable"`
	ProxyServer     string        `json:"proxy_server"`
	ProxyOverride   string        `json:"proxy_override"`
	RoutesToCheck   []routeRow    `json:"routes_to_check"`  // for our common destinations
	ListeningPorts  []listenPort  `json:"listening_ports"`  // 3067, 9090, etc.
	VPNProcesses    []processInfo `json:"vpn_processes"`
	WatchdogPID     int           `json:"watchdog_pid"`
	SingBoxPID      int           `json:"sing_box_pid"`
	FirewallProfiles []firewallProfile `json:"firewall_profiles"`
}

type listenPort struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	PID     int    `json:"pid"`
	Process string `json:"process"`
}

type firewallProfile struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

func main() {
	format := flag.String("format", "text", "text | json")
	output := flag.String("output", "-", "output path; - = stdout")
	diffPath := flag.String("diff", "", "diff against this baseline snapshot file")
	targets := flag.String("targets", "", "extra comma-separated IPv4 addresses to trace a route for (a VPN headend, a corp gateway)")
	flag.Parse()

	snap := collect(strings.Split(*targets, ","))

	if *diffPath != "" {
		var baseline snapshot
		data, err := os.ReadFile(*diffPath)
		if err != nil {
			exitErr(2, fmt.Errorf("read baseline: %w", err))
		}
		if err := json.Unmarshal(data, &baseline); err != nil {
			exitErr(2, fmt.Errorf("parse baseline: %w", err))
		}
		printDiff(baseline, snap)
		return
	}

	var out []byte
	var err error
	if *format == "json" {
		out, err = json.MarshalIndent(snap, "", "  ")
	} else {
		out = []byte(textDigest(snap))
	}
	if err != nil {
		exitErr(2, err)
	}
	if *output == "-" || *output == "" {
		os.Stdout.Write(out)
		os.Stdout.WriteString("\n")
		return
	}
	if err := os.WriteFile(*output, out, 0o644); err != nil {
		exitErr(2, err)
	}
	fmt.Fprintf(os.Stderr, "[ok] wrote %d bytes to %s\n", len(out), *output)
}

// collect runs the full set of PowerShell probes and assembles a snapshot.
// Each probe is best-effort — if PS errors out, we leave that slice empty
// and keep going. The whole point is to never crash mid-investigation.
func collect(extraTargets []string) snapshot {
	snap := snapshot{At: time.Now()}
	snap.Adapters = collectAdapters()
	snap.NRPTRules = collectNRPT()
	snap.ProxyEnable, snap.ProxyServer, snap.ProxyOverride = collectProxy()
	snap.RoutesToCheck = collectRoutes(routeTargets(snap, extraTargets))
	snap.ListeningPorts = collectListenPorts()
	snap.VPNProcesses, snap.WatchdogPID, snap.SingBoxPID = collectProcesses()
	snap.FirewallProfiles = collectFirewall()
	return snap
}

// runPSJSON invokes powershell.exe with the given command, expecting
// JSON output. Returns the raw stdout (without leading/trailing
// whitespace) or empty string + error.
func runPSJSON(script string) ([]byte, error) {
	cmd := exec.Command("powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", script)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return out, nil
}

func collectAdapters() []adapterInfo {
	script := `
$adapters = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue
$out = foreach ($a in $adapters) {
  $dns = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -EA SilentlyContinue).ServerAddresses
  $ips = (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -EA SilentlyContinue).IPAddress
  [PSCustomObject]@{
    name = $a.Name
    description = $a.InterfaceDescription
    status = [string]$a.Status
    admin_status = [string]$a.AdminStatus
    if_index = [int]$a.ifIndex
    dns_v4 = @($dns)
    ipv4 = @($ips)
  }
}
$out | ConvertTo-Json -Depth 4 -Compress`
	data, err := runPSJSON(script)
	if err != nil {
		return nil
	}
	var list []adapterInfo
	// JSON may be a single object if there's exactly one adapter; force array.
	s := strings.TrimSpace(string(data))
	if s == "" {
		return nil
	}
	if !strings.HasPrefix(s, "[") {
		s = "[" + s + "]"
	}
	_ = json.Unmarshal([]byte(s), &list)
	return list
}

func collectNRPT() []nrptRule {
	script := `Get-DnsClientNrptRule -EA SilentlyContinue | Where-Object { $_.NameServers -or $_.Namespace } | ForEach-Object {
  [PSCustomObject]@{
    namespace = @($_.Namespace)
    name_servers = @($_.NameServers)
  }
} | ConvertTo-Json -Depth 4 -Compress`
	data, err := runPSJSON(script)
	if err != nil {
		return nil
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return nil
	}
	if !strings.HasPrefix(s, "[") {
		s = "[" + s + "]"
	}
	var rules []nrptRule
	_ = json.Unmarshal([]byte(s), &rules)
	return rules
}

func collectProxy() (bool, string, string) {
	script := `$r = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -EA SilentlyContinue
[PSCustomObject]@{ enable=[bool]$r.ProxyEnable; server=$r.ProxyServer; override=$r.ProxyOverride } | ConvertTo-Json -Compress`
	data, err := runPSJSON(script)
	if err != nil {
		return false, "", ""
	}
	var p struct {
		Enable   bool   `json:"enable"`
		Server   string `json:"server"`
		Override string `json:"override"`
	}
	_ = json.Unmarshal(data, &p)
	return p.Enable, p.Server, p.Override
}

// routeTargets is the set "where does this IP go" is asked for — the question
// asked most often: the explicit -targets first, then every DNS server NRPT
// and the adapters point at (split-DNS servers behind a tunnel are where a
// route goes wrong), the pilot's TUN DNS and one public resolver. Derived
// from the snapshot itself, so the tool carries no site's addresses.
func routeTargets(snap snapshot, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsUnspecified() {
			return
		}
		s := ip.To4().String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		add(s)
	}
	for _, r := range snap.NRPTRules {
		for _, s := range r.NameServers {
			add(s)
		}
	}
	for _, a := range snap.Adapters {
		for _, s := range a.DNSv4 {
			add(s)
		}
	}
	add("172.19.0.2")
	add("1.1.1.1")
	return out
}

func collectRoutes(targets []string) []routeRow {
	var out []routeRow
	for _, ip := range targets {
		script := fmt.Sprintf(`$r = Find-NetRoute -RemoteIPAddress %s -EA SilentlyContinue | Select-Object -First 1
if ($r) {
  [PSCustomObject]@{
    destination = '%s'
    next_hop = [string]$r.NextHop
    interface_alias = [string]$r.InterfaceAlias
    route_metric = [int]$r.RouteMetric
    interface_metric = [int]$r.InterfaceMetric
  } | ConvertTo-Json -Compress
}`, ip, ip)
		data, err := runPSJSON(script)
		if err != nil || len(strings.TrimSpace(string(data))) == 0 {
			continue
		}
		var rr routeRow
		if err := json.Unmarshal(data, &rr); err == nil {
			out = append(out, rr)
		}
	}
	return out
}

func collectListenPorts() []listenPort {
	// Limited to ports relevant to our stack to keep output focused.
	ports := []int{53, 80, 443, 3057, 3067, 9090}
	var out []listenPort
	for _, p := range ports {
		script := fmt.Sprintf(`Get-NetTCPConnection -State Listen -LocalPort %d -EA SilentlyContinue | ForEach-Object {
  $proc = (Get-Process -Id $_.OwningProcess -EA SilentlyContinue).Name
  [PSCustomObject]@{
    address = [string]$_.LocalAddress
    port = [int]$_.LocalPort
    pid = [int]$_.OwningProcess
    process = [string]$proc
  } | ConvertTo-Json -Compress
}`, p)
		data, err := runPSJSON(script)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var lp listenPort
			if err := json.Unmarshal([]byte(line), &lp); err == nil {
				out = append(out, lp)
			}
		}
	}
	return out
}

func collectProcesses() ([]processInfo, int, int) {
	script := `$names = 'watchdog','sing-box','openvpn','openvpn-gui','openvpnserv','openvpnserv2','vpnagent','csc_ui','vpncli','karing','karingService'
$out = foreach ($n in $names) {
  Get-Process $n -EA SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{ pid=[int]$_.Id; name=[string]$_.Name; path=[string]$_.Path }
  }
}
$out | ConvertTo-Json -Depth 3 -Compress`
	data, err := runPSJSON(script)
	if err != nil {
		return nil, 0, 0
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return nil, 0, 0
	}
	if !strings.HasPrefix(s, "[") {
		s = "[" + s + "]"
	}
	var procs []processInfo
	_ = json.Unmarshal([]byte(s), &procs)
	var wpid, sbpid int
	for _, p := range procs {
		switch p.Name {
		case "watchdog":
			wpid = p.PID
		case "sing-box":
			sbpid = p.PID
		}
	}
	return procs, wpid, sbpid
}

func collectFirewall() []firewallProfile {
	script := `Get-NetFirewallProfile | ForEach-Object {
  [PSCustomObject]@{ name=[string]$_.Name; enabled=[bool]$_.Enabled }
} | ConvertTo-Json -Compress`
	data, err := runPSJSON(script)
	if err != nil {
		return nil
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return nil
	}
	if !strings.HasPrefix(s, "[") {
		s = "[" + s + "]"
	}
	var out []firewallProfile
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

// textDigest emits a tabular human-readable view suitable for a quick
// "what's the system look like right now" glance.
func textDigest(s snapshot) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== Snapshot at %s ===\n", s.At.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&sb, "\nWatchdog PID: %d   sing-box PID: %d\n", s.WatchdogPID, s.SingBoxPID)

	fmt.Fprintln(&sb, "\n--- VPN processes ---")
	sort.Slice(s.VPNProcesses, func(i, j int) bool { return s.VPNProcesses[i].Name < s.VPNProcesses[j].Name })
	for _, p := range s.VPNProcesses {
		fmt.Fprintf(&sb, "  %-20s PID=%d\n", p.Name, p.PID)
	}

	fmt.Fprintln(&sb, "\n--- Adapters with DNS or IP ---")
	for _, a := range s.Adapters {
		if len(a.DNSv4) == 0 && len(a.IPv4) == 0 {
			continue
		}
		fmt.Fprintf(&sb, "  %-40s Status=%-13s DNS=[%s]  IP=[%s]\n",
			a.Name, a.Status,
			strings.Join(a.DNSv4, ","),
			strings.Join(a.IPv4, ","))
	}

	fmt.Fprintln(&sb, "\n--- NRPT rules ---")
	for _, r := range s.NRPTRules {
		fmt.Fprintf(&sb, "  %s → %s\n",
			strings.Join(r.Namespace, ","),
			strings.Join(r.NameServers, ","))
	}

	fmt.Fprintln(&sb, "\n--- WinINET Proxy ---")
	fmt.Fprintf(&sb, "  Enable=%v Server=%s\n  Override=%s\n", s.ProxyEnable, s.ProxyServer, s.ProxyOverride)

	fmt.Fprintln(&sb, "\n--- Routes to common targets ---")
	for _, r := range s.RoutesToCheck {
		fmt.Fprintf(&sb, "  %-16s → %s (metric %d/%d, next-hop %s)\n",
			r.Destination, r.InterfaceAlias, r.RouteMetric, r.InterfaceMetric, r.NextHop)
	}

	fmt.Fprintln(&sb, "\n--- Listening ports ---")
	for _, p := range s.ListeningPorts {
		fmt.Fprintf(&sb, "  %s:%d  PID=%d (%s)\n", p.Address, p.Port, p.PID, p.Process)
	}

	fmt.Fprintln(&sb, "\n--- Firewall ---")
	for _, f := range s.FirewallProfiles {
		fmt.Fprintf(&sb, "  %s: %v\n", f.Name, f.Enabled)
	}
	return sb.String()
}

// printDiff highlights what changed between baseline and current. The
// goal is to answer "what did our intervention change in the OS" with
// one command. Today I tracked these changes by eyeballing 20 separate
// PS outputs over time — this tool replaces that drudgery.
func printDiff(baseline, current snapshot) {
	fmt.Printf("Baseline: %s\nCurrent:  %s\nDelta:    %s\n\n",
		baseline.At.Format(time.RFC3339), current.At.Format(time.RFC3339),
		current.At.Sub(baseline.At).Round(time.Second))

	// Adapter DNS lists
	fmt.Println("--- Adapter DNS-list changes ---")
	bAdapter := indexAdapters(baseline.Adapters)
	cAdapter := indexAdapters(current.Adapters)
	allNames := unionKeys(bAdapter, cAdapter)
	for _, n := range allNames {
		b, _ := bAdapter[n]
		c, _ := cAdapter[n]
		bDNS := strings.Join(b.DNSv4, ",")
		cDNS := strings.Join(c.DNSv4, ",")
		if bDNS != cDNS {
			fmt.Printf("  %s:\n    was: [%s]\n    now: [%s]\n", n, bDNS, cDNS)
		}
		if b.Status != c.Status && (b.Status != "" || c.Status != "") {
			fmt.Printf("  %s: status %s → %s\n", n, b.Status, c.Status)
		}
	}

	// NRPT
	fmt.Println("\n--- NRPT changes ---")
	if !sameNRPT(baseline.NRPTRules, current.NRPTRules) {
		fmt.Println("  was:")
		for _, r := range baseline.NRPTRules {
			fmt.Printf("    %s → %s\n", strings.Join(r.Namespace, ","), strings.Join(r.NameServers, ","))
		}
		fmt.Println("  now:")
		for _, r := range current.NRPTRules {
			fmt.Printf("    %s → %s\n", strings.Join(r.Namespace, ","), strings.Join(r.NameServers, ","))
		}
	} else {
		fmt.Println("  (no changes)")
	}

	// Proxy
	if baseline.ProxyOverride != current.ProxyOverride {
		fmt.Println("\n--- ProxyOverride change ---")
		fmt.Printf("  was: %s\n  now: %s\n", baseline.ProxyOverride, current.ProxyOverride)
	}

	// Routes
	fmt.Println("\n--- Route changes for tracked targets ---")
	bRoute := indexRoutes(baseline.RoutesToCheck)
	cRoute := indexRoutes(current.RoutesToCheck)
	for _, dest := range unionKeys(bRoute, cRoute) {
		b, _ := bRoute[dest]
		c, _ := cRoute[dest]
		if b.InterfaceAlias != c.InterfaceAlias {
			fmt.Printf("  %s: %s → %s\n", dest, ifaceOrNone(b.InterfaceAlias), ifaceOrNone(c.InterfaceAlias))
		}
	}

	// Process churn
	fmt.Println("\n--- VPN process churn ---")
	bProc := indexProcs(baseline.VPNProcesses)
	cProc := indexProcs(current.VPNProcesses)
	for _, n := range unionKeys(bProc, cProc) {
		_, hadBefore := bProc[n]
		_, hadAfter := cProc[n]
		switch {
		case !hadBefore && hadAfter:
			fmt.Printf("  + %s started (PID %d)\n", n, cProc[n].PID)
		case hadBefore && !hadAfter:
			fmt.Printf("  - %s stopped (was PID %d)\n", n, bProc[n].PID)
		case bProc[n].PID != cProc[n].PID:
			fmt.Printf("  ~ %s restarted: %d → %d\n", n, bProc[n].PID, cProc[n].PID)
		}
	}
}

func indexAdapters(in []adapterInfo) map[string]adapterInfo {
	m := make(map[string]adapterInfo, len(in))
	for _, a := range in {
		m[a.Name] = a
	}
	return m
}

func indexRoutes(in []routeRow) map[string]routeRow {
	m := make(map[string]routeRow, len(in))
	for _, r := range in {
		m[r.Destination] = r
	}
	return m
}

func indexProcs(in []processInfo) map[string]processInfo {
	m := make(map[string]processInfo, len(in))
	for _, p := range in {
		m[p.Name] = p
	}
	return m
}

// unionKeys returns the sorted union of keys from two maps. Used to
// iterate "everything that appears in either snapshot" once.
func unionKeys[V any](a, b map[string]V) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameNRPT(a, b []nrptRule) bool {
	if len(a) != len(b) {
		return false
	}
	keyOf := func(r nrptRule) string {
		return strings.Join(r.Namespace, ",") + "→" + strings.Join(r.NameServers, ",")
	}
	seen := make(map[string]int, len(a))
	for _, r := range a {
		seen[keyOf(r)]++
	}
	for _, r := range b {
		k := keyOf(r)
		if seen[k] == 0 {
			return false
		}
		seen[k]--
	}
	return true
}

func ifaceOrNone(s string) string {
	if s == "" {
		return "(no route)"
	}
	return s
}

func exitErr(code int, err error) {
	fmt.Fprintf(os.Stderr, "[error] %v\n", err)
	os.Exit(code)
}
