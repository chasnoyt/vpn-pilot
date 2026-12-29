package ui

import (
	"strings"
	"testing"
	"time"
	"unicode"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/routingmaster"
	"singbox-watchdog/internal/wizard"
)

func TestStartupAndClientHintsInEnglish(t *testing.T) {
	previous := i18n.Language()
	t.Cleanup(func() { _ = i18n.Configure(previous) })
	if err := i18n.Configure("en"); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	picker := newConfigPickerModel(StartupPicker{
		Choices: []ConfigChoice{{Alias: "office", Path: "config.office.yaml"}},
		Timeout: 10 * time.Second,
	}, now)
	pickerOutput := picker.renderString(120, 32, nil, now.Add(100*time.Millisecond))
	startup := renderFirstStartScreen(120, 32, nil, nil, nil, 0, true, "*")
	routes := routingmaster.New(&config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual},
	}, "config.yaml", routingmaster.Snapshot{}, nil)
	screens := []struct{ output, want string }{
		{pickerOutput, "Starting \"office\" in 10s"},
		{pickerOutput, "[ctrl+c] quit"},
		{startup, "First-time setup"},
		{startup, "Scanning adapters"},
		{wizard.New(&config.Config{}, "config.yaml").View().Content, "Review your changes"},
		{routes.View().Content, "The current routing policy comes from your sing-box JSON."},
		{defaultHint(ClientRow{Name: "demo", Type: config.TypeProxy, Port: 1080}), "port 1080 is not responding"},
		{clientNextAction(ClientRow{Name: "demo", Hint: config.PresetHint("openvpn-gui")}, events.Frozen), "Start OpenVPN GUI"},
	}
	for _, screen := range screens {
		if !strings.Contains(screen.output, screen.want) || strings.ContainsFunc(screen.output, func(r rune) bool {
			return unicode.Is(unicode.Cyrillic, r)
		}) {
			t.Errorf("expected English output containing %q, got %q", screen.want, screen.output)
		}
	}
}
