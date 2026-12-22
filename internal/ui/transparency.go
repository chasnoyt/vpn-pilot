package ui

import (
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/discover"
)

// refreshTransparencySnapshotCmd reads WinHTTP / WinINET / env-proxy plus
// the hosts file and the Windows DNS resolver cache in parallel-ish
// (PowerShell does the WinHTTP/WinINET sequence inside SystemProxy()) and
// returns a single transparencySnapshotMsg. All three fall back to zero
// values when their underlying primitive errors out, so the cmd never
// returns an error message.
func refreshTransparencySnapshotCmd() tea.Cmd {
	return func() tea.Msg {
		now := time.Now()
		return transparencySnapshotMsg{
			sysProxy: discover.SystemProxy(),
			hosts:    discover.Hosts(),
			dnsCache: discover.DNSCache(),
			inbound:  discover.InboundConnections(),
			appEnv:   discover.AppEnv(),
			at:       now,
		}
	}
}

// applyTransparencySnapshotMsg captures the latest WinHTTP/WinINET/hosts/
// DNS-cache snapshot. Idempotent — replaces fields wholesale (no incremental
// merging) since these signals are simple state, not deltas.
func (m *model) applyTransparencySnapshotMsg(msg transparencySnapshotMsg) {
	m.transparencyBusy = false
	m.sysProxy = msg.sysProxy
	m.hostsEntries = msg.hosts
	m.dnsCacheEntries = msg.dnsCache
	m.inbound = msg.inbound
	m.appEnv = msg.appEnv
	m.transparencyAt = msg.at
}
