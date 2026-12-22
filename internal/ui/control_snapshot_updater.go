package ui

import "time"

const controlSnapshotInterval = 5 * time.Second

type controlSnapshotUpdater struct {
	interval time.Duration
}

func newControlSnapshotUpdater() controlSnapshotUpdater {
	return controlSnapshotUpdater{interval: controlSnapshotInterval}
}

// shouldStart gates the control-tab Owner Snapshot refresh. The tick scheduler
// warms it once after startup/discovery, then only while a consuming tab is
// visible. Native calls still have a cost, especially full process paths.
func (u controlSnapshotUpdater) shouldStart(m model, now time.Time) bool {
	if m.controlSnapshotBusy || !m.terminalFocused {
		return false
	}
	if !m.lastKeyAt.IsZero() && now.Sub(m.lastKeyAt) < systemClientKeyIdleDelay {
		return false
	}
	if m.controlSnapshotAt.IsZero() {
		return true
	}
	// The Lenses tree reads the same owner/adapter snapshot, so keep it fresh
	// there too; on all other tabs the data is invisible and the scan is waste.
	if m.activeTab != tabControl && m.activeTab != tabLenses {
		return false
	}
	interval := u.interval
	if interval <= 0 {
		interval = controlSnapshotInterval
	}
	return now.Sub(m.controlSnapshotAt) >= interval
}
