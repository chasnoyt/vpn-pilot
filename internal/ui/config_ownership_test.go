package ui

import (
	"reflect"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/wizard"
)

// ensureMaps makes the fixture editable the way the real editors do (they
// allocate the maps themselves on first insert).
func ensureMaps(cfg *config.Config) {
	if cfg.Clients == nil {
		cfg.Clients = map[string]config.ClientSpec{}
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string][]string{}
	}
}

// B119 ownership contract on the TUI side: sub-editors work on a Clone and
// are adopted only on save; a cancelled edit must leave the working copy
// exactly as it was.
func TestWizardCancelLeavesWorkingConfigUntouched(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	before := m.cfg.Clone()

	m.wizard = wizard.New(m.cfg.Clone(), m.cfgPath)
	edited := m.wizard.Config()
	if edited == m.cfg {
		t.Fatal("wizard must edit a Clone, not the TUI's working copy")
	}
	ensureMaps(edited)
	edited.DefaultProfile = "mutated"
	edited.Clients["mutated"] = config.ClientSpec{Type: config.TypeProxy, Kind: "karing", Port: 1}

	m, _ = m.handleWizardDone(wizard.DoneMsg{Saved: false})
	if m.wizard != nil {
		t.Fatal("wizard handle must be cleared")
	}
	if !reflect.DeepEqual(m.cfg, before) {
		t.Fatalf("cancelled wizard changed the working copy:\n got %+v\nwant %+v", m.cfg, before)
	}
}

func TestWizardSaveAdoptsEditedConfig(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	m.wizard = wizard.New(m.cfg.Clone(), m.cfgPath)
	edited := m.wizard.Config()
	ensureMaps(edited)
	edited.DefaultProfile = "corp"
	edited.Clients["added"] = config.ClientSpec{Type: config.TypeProxy, Kind: "karing", Port: 1}
	edited.Profiles["corp"] = append(edited.Profiles["corp"], "added")

	m, _ = m.handleWizardDone(wizard.DoneMsg{Saved: true})
	if m.cfg != edited {
		t.Fatal("saved wizard config must become the working copy")
	}
	if _, ok := m.cfg.Clients["added"]; !ok {
		t.Fatal("adopted config lost the edit")
	}
}

// A snapshot produced outside the TUI (first-start initialization) arrives
// as ConfigApplied and replaces the working copy wholesale.
func TestConfigAppliedEventReplacesWorkingConfig(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	fresh := m.cfg.Clone()
	ensureMaps(fresh)
	fresh.DefaultProfile = "corp"
	fresh.Clients["discovered"] = config.ClientSpec{Type: config.TypeProxy, Kind: "karing", Port: 3067}
	fresh.Profiles["corp"] = append(fresh.Profiles["corp"], "discovered")

	m.applyEvent(events.Event{Kind: events.ConfigApplied, At: time.Now(), Config: fresh})
	if m.cfg != fresh {
		t.Fatal("ConfigApplied must be adopted as the working copy")
	}
	rows := m.profileClients["corp"]
	found := false
	for _, r := range rows {
		if r.Name == "discovered" {
			found = true
		}
	}
	if !found {
		t.Fatalf("profile rows must be rebuilt from the adopted config, got %+v", rows)
	}

	// nil payload is ignored rather than wiping the working copy.
	m.applyEvent(events.Event{Kind: events.ConfigApplied, At: time.Now()})
	if m.cfg != fresh {
		t.Fatal("ConfigApplied without a payload must keep the working copy")
	}
}
