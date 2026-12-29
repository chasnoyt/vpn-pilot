package ui

import "strings"

// runtimeHint maps a recurring runtime symptom (keyed by the RuntimeAlert /
// doctor Finding Field) to a concrete fix and the in-TUI hotkey that helps.
// It codifies the CLAUDE.md "грабли" so the user sees symptom → solution
// without leaving the app or reading docs (QW3 / PLAN.UX P0 #4).
// Presentation-only: nothing here mutates state.
type runtimeHint struct {
	field   string // exact Field, or a "prefix." matched against Field
	symptom string
	fix     string
	hotkey  string // empty = no single-key fix
}

// runtimeHints is the curated table. Order is the display order.
func runtimeHints() []runtimeHint {
	return []runtimeHint{
		{"routes.default", "default route hijacked by a competing VPN/TUN",
			"turn off the competing client's TUN (keep its proxy on)", "v"},
		{"routes.arbitration", "watchdog is reclaiming the default route",
			"expected with route_arbitration: active; set passive to stop", ""},
		{"dns.owner", "DNS owned by a competing VPN-like interface",
			"turn off that client's TUN/DNS; keep its system proxy on", "v"},
		{"egress.ipv6_leak", "public IPv6 reachable while sing-box has no v6",
			"disable IPv6 on the adapter, or give the TUN an IPv6 address and routes", ""},
		{"egress.geo_mismatch", "exit geo differs from the profile's expected",
			"the profile's underlay may be down — check client + routing", "d"},
		{"clients.", "a proxy client still has its own TUN active",
			"turn off that client's TUN mode; keep its system proxy on", "v"},
		{"sing-box:config", "sing-box config invalid or binary missing",
			"open Advanced Config [w], or run scripts/fetch-singbox.ps1", "w"},
	}
}

// hintForField resolves the best hint for an alert Field: exact match first,
// then a "prefix." match (e.g. clients.<name>.kind → "clients.").
func hintForField(field string) (runtimeHint, bool) {
	field = strings.TrimSpace(field)
	if field == "" {
		return runtimeHint{}, false
	}
	for _, h := range runtimeHints() {
		if h.field == field {
			return h, true
		}
	}
	for _, h := range runtimeHints() {
		if strings.HasSuffix(h.field, ".") && strings.HasPrefix(field, h.field) {
			return h, true
		}
	}
	return runtimeHint{}, false
}

// symptomFixSection renders the hint table as a help-popup section so [?]
// always shows the symptom→fix reference.
func symptomFixSection() helpSection {
	items := make([]helpKey, 0, len(runtimeHints()))
	for _, h := range runtimeHints() {
		key := h.hotkey
		if key == "" {
			key = "—"
		}
		items = append(items, helpKey{keys: key, desc: h.symptom + " → " + h.fix})
	}
	return helpSection{title: "Symptom → Fix", items: items}
}
