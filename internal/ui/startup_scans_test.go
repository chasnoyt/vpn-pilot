package ui

import (
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"singbox-watchdog/internal/events"
)

func TestStartupScansWaitForRoutingThenRunOneAtATime(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.activeTab = tabControl // Even a consuming tab must wait during startup.
	base := time.Now()
	assertIdle := func(m model) {
		t.Helper()
		if m.systemScanBusy || m.controlSnapshotBusy || m.transparencyBusy || m.adapterStatsBusy || m.clashSnapshotBusy {
			t.Fatal("startup launched background collectors")
		}
	}
	updated, _ := m.handleTick(base)
	assertIdle(updated.(model))
	m.applyEvent(events.Event{Kind: events.Running, At: base})
	updated, _ = m.handleTick(base.Add(startupSnapshotDelay - time.Nanosecond))
	assertIdle(updated.(model))
	now := base.Add(startupSnapshotDelay)
	updated, _ = m.handleTick(now)
	m = updated.(model)
	if !m.systemScanBusy || m.controlSnapshotBusy || m.transparencyBusy {
		t.Fatal("only system discovery should start first")
	}
	updated, _ = m.handleTick(now.Add(time.Second))
	m = updated.(model)
	if m.controlSnapshotBusy || m.transparencyBusy {
		t.Fatal("heavy scans overlapped outstanding discovery")
	}
	m.applySystemClientsMsg(systemClientsMsg{at: now.Add(time.Second)})
	updated, _ = m.handleTick(now.Add(2 * time.Second))
	m = updated.(model)
	if !m.controlSnapshotBusy || m.systemScanBusy || m.transparencyBusy {
		t.Fatal("control must warm separately after discovery")
	}
	m.controlSnapshotBusy = false
	m.controlSnapshotAt = now.Add(2 * time.Second)
	updated, _ = m.handleTick(now.Add(3 * time.Second))
	m = updated.(model)
	if !m.transparencyBusy || m.controlSnapshotBusy || m.systemScanBusy {
		t.Fatal("visible transparency must eventually refresh separately")
	}
}

func TestFirstStartStillDiscoversBeforeRouting(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.firstStart = newFirstStartModel()
	m.systemScanBusy = true // Same setup as ui.Run.
	batch := m.Init()().(tea.BatchMsg)
	if len(batch) != 4 {
		t.Fatalf("first start must include discovery: %d commands", len(batch))
	}
	updated, _ := m.handleTick(time.Now())
	nm := updated.(model)
	if nm.controlSnapshotBusy || nm.transparencyBusy || nm.adapterStatsBusy {
		t.Fatal("first-start selection started unrelated collectors")
	}
}

func TestConfigPickerDoesNotLaunchCollectors(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.configPicker = &configPickerModel{}
	updated, _ := m.handleTick(time.Now())
	nm := updated.(model)
	if nm.systemScanBusy || nm.controlSnapshotBusy || nm.transparencyBusy {
		t.Fatal("config picker must leave collectors idle")
	}
}
