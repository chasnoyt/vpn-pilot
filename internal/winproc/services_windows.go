//go:build windows

package winproc

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Services enumerates every accessible Windows service via the Service Control
// Manager. Per-call cost is roughly 1 ms (ListServices via EnumServicesStatusEx)
// + ~50 µs per OpenService×Config×Query loop iteration. A typical Windows host
// has 200–300 services, so total budget ~10–15 ms — well under the 3 s
// routediag.LiveSnapshot timeout.
//
// Best-effort: services for which the caller lacks SERVICE_QUERY_CONFIG are
// silently skipped (same contract as `Get-Service`). Cannot fail in a way that
// would lose ALL services unless the SCM itself is unreachable.
func Services() ([]ServiceInfo, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()

	names, err := m.ListServices()
	if err != nil {
		return nil, err
	}

	out := make([]ServiceInfo, 0, len(names))
	for _, name := range names {
		s, err := m.OpenService(name)
		if err != nil {
			continue
		}
		cfg, cfgErr := s.Config()
		status, statusErr := s.Query()
		s.Close()

		display := name
		startType := "Unknown"
		state := "Unknown"
		if cfgErr == nil {
			if cfg.DisplayName != "" {
				display = cfg.DisplayName
			}
			startType = serviceStartTypeString(cfg.StartType, cfg.DelayedAutoStart)
		}
		if statusErr == nil {
			state = serviceStateString(status.State)
		}
		out = append(out, ServiceInfo{
			Name:        name,
			DisplayName: display,
			Status:      state,
			StartType:   startType,
		})
	}
	return out, nil
}

// serviceStateString matches the strings PowerShell `Get-Service` returns so
// downstream code can compare without reformatting.
func serviceStateString(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "Stopped"
	case svc.StartPending:
		return "StartPending"
	case svc.StopPending:
		return "StopPending"
	case svc.Running:
		return "Running"
	case svc.ContinuePending:
		return "ContinuePending"
	case svc.PausePending:
		return "PausePending"
	case svc.Paused:
		return "Paused"
	}
	return "Unknown"
}

// serviceStartTypeString matches `Get-Service` StartType. SERVICE_AUTO_START
// can be either "Automatic" or "Automatic (Delayed Start)" — we collapse the
// delayed variant into "AutomaticDelayed" so callers can string-match without
// parsing parentheses.
func serviceStartTypeString(startType uint32, delayed bool) string {
	switch startType {
	case windows.SERVICE_BOOT_START:
		return "Boot"
	case windows.SERVICE_SYSTEM_START:
		return "System"
	case windows.SERVICE_AUTO_START:
		if delayed {
			return "AutomaticDelayed"
		}
		return "Automatic"
	case windows.SERVICE_DEMAND_START:
		return "Manual"
	case windows.SERVICE_DISABLED:
		return "Disabled"
	}
	return "Unknown"
}
