package ui

import (
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func testPicker(t *testing.T, p StartupPicker) *configPickerModel {
	t.Helper()
	if p.Choices == nil {
		p.Choices = []ConfigChoice{
			{Alias: "home", Path: `D:\pilot\config.yaml`, Note: "no RU exit"},
			{Alias: "ru-exit", Path: `D:\pilot\config.ru-exit.yaml`, Note: "RU exit"},
		}
	}
	return newConfigPickerModel(p, time.Now())
}

// press feeds one key and returns the message the resulting command produced
// (nil when the model issued no command).
func press(t *testing.T, m *configPickerModel, key string) (*configPickerModel, tea.Msg) {
	t.Helper()
	next, cmd := m.Update(keyMsgFor(key))
	pm, ok := next.(*configPickerModel)
	if !ok {
		t.Fatalf("Update returned %T, want *configPickerModel", next)
	}
	if cmd == nil {
		return pm, nil
	}
	return pm, cmd()
}

func typeText(t *testing.T, m *configPickerModel, text string) *configPickerModel {
	t.Helper()
	for _, r := range text {
		m, _ = press(t, m, string(r))
	}
	return m
}

func doneMsg(t *testing.T, msg tea.Msg) configPickerDoneMsg {
	t.Helper()
	done, ok := msg.(configPickerDoneMsg)
	if !ok {
		t.Fatalf("expected configPickerDoneMsg, got %T (%v)", msg, msg)
	}
	return done
}

func TestStartupProfileSelection(t *testing.T) {
	p := StartupPicker{Profiles: func(string) ([]string, error) { return []string{"home", "office"}, nil }}
	m := testPicker(t, p)
	m, msg := press(t, m, "enter")
	if msg != nil || m.mode != pickerModeProfile {
		t.Fatal("config must open the profile list")
	}
	if !strings.Contains(m.renderString(92, 24, nil, time.Now()), "office") {
		t.Fatal("profile missing from menu")
	}
	m, _ = press(t, m, "esc")
	if m.mode != pickerModeList {
		t.Fatal("escape must return to configs")
	}
	m, _ = press(t, m, "enter")
	m, _ = press(t, m, "down")
	_, msg = press(t, m, "enter")
	got := doneMsg(t, msg)
	if got.Profile != "office" || got.Path != m.choices[0].Path {
		t.Fatalf("unexpected selection: %+v", got)
	}
}

func TestPickerDigitSelectsRow(t *testing.T) {
	m := testPicker(t, StartupPicker{})
	_, msg := press(t, m, "2")
	if got := doneMsg(t, msg).Path; got != `D:\pilot\config.ru-exit.yaml` {
		t.Fatalf("Path = %q, want the second row", got)
	}
}

func TestPickerEnterTakesFocusedRowAndDefaultIsPreselected(t *testing.T) {
	m := testPicker(t, StartupPicker{Default: `D:\pilot\config.ru-exit.yaml`})
	if m.focus != 1 {
		t.Fatalf("focus = %d, want the default row (1)", m.focus)
	}
	_, msg := press(t, m, "enter")
	if got := doneMsg(t, msg).Path; got != `D:\pilot\config.ru-exit.yaml` {
		t.Fatalf("Path = %q, want the focused row", got)
	}
}

func TestPickerArrowsMoveFocus(t *testing.T) {
	m := testPicker(t, StartupPicker{})
	m, _ = press(t, m, "down")
	if m.focus != 1 {
		t.Fatalf("focus = %d after down, want 1", m.focus)
	}
	m, _ = press(t, m, "up")
	if m.focus != 0 {
		t.Fatalf("focus = %d after up, want 0", m.focus)
	}
}

// A digit is a row hotkey only while the input line is empty; once the user is
// typing a file name, digits must reach the text (config2.yaml is a real name).
func TestPickerDigitGoesToInputWhileTyping(t *testing.T) {
	m := testPicker(t, StartupPicker{})
	m = typeText(t, m, "conf")
	m, msg := press(t, m, "2")
	// The text input answers with its own commands (cursor blink); only a
	// done message would mean the digit was taken as a row hotkey.
	if _, isDone := msg.(configPickerDoneMsg); isDone {
		t.Fatalf("typing a digit into a non-empty input must not select a row, got %v", msg)
	}
	if got := m.input.Value(); got != "conf2" {
		t.Fatalf("input = %q, want conf2", got)
	}
}

func TestPickerRejectsInvalidNameAndKeepsTheMenu(t *testing.T) {
	m := testPicker(t, StartupPicker{
		Validate: func(raw string) (string, []string, error) {
			return "", nil, errors.New("config must be a .yaml / .yml file")
		},
	})
	m = typeText(t, m, "notes.txt")
	m, msg := press(t, m, "enter")
	if msg != nil {
		t.Fatalf("invalid input must not start anything, got %v", msg)
	}
	if m.mode != pickerModeList {
		t.Fatalf("mode = %v, want the list to stay", m.mode)
	}
	if !strings.Contains(m.status, ".yaml") || m.statusKind != 3 {
		t.Fatalf("status = %q kind %d, want the loader error rendered as an error", m.status, m.statusKind)
	}
}

func TestPickerValidNewFileAsksForAliasThenStarts(t *testing.T) {
	var savedAlias, savedPath string
	m := testPicker(t, StartupPicker{
		Validate: func(raw string) (string, []string, error) {
			return `D:\pilot\config.office.yaml`, nil, nil
		},
		Save: func(alias, path string) error {
			savedAlias, savedPath = alias, path
			return nil
		},
	})
	m = typeText(t, m, "config.office.yaml")
	m, msg := press(t, m, "enter")
	if msg != nil {
		t.Fatalf("a validated file must ask for an alias before starting, got %v", msg)
	}
	if m.mode != pickerModeAlias {
		t.Fatalf("mode = %v, want alias mode", m.mode)
	}
	if m.input.Placeholder != "office" {
		t.Fatalf("alias placeholder = %q, want the derived default", m.input.Placeholder)
	}

	// Empty alias + Enter accepts the suggestion.
	_, msg = press(t, m, "enter")
	if got := doneMsg(t, msg).Path; got != `D:\pilot\config.office.yaml` {
		t.Fatalf("Path = %q, want the newly registered config", got)
	}
	if savedAlias != "office" || savedPath != `D:\pilot\config.office.yaml` {
		t.Fatalf("Save got (%q, %q), want (office, the new path)", savedAlias, savedPath)
	}
}

func TestPickerTypedAliasIsSaved(t *testing.T) {
	var savedAlias string
	m := testPicker(t, StartupPicker{
		Validate: func(raw string) (string, []string, error) { return `D:\pilot\config.office.yaml`, nil, nil },
		Save:     func(alias, path string) error { savedAlias = alias; return nil },
	})
	m = typeText(t, m, "config.office.yaml")
	m, _ = press(t, m, "enter")
	m = typeText(t, m, "work")
	_, msg := press(t, m, "enter")
	doneMsg(t, msg)
	if savedAlias != "work" {
		t.Fatalf("saved alias = %q, want work", savedAlias)
	}
}

func TestPickerRejectedAliasKeepsTheAliasPrompt(t *testing.T) {
	m := testPicker(t, StartupPicker{
		Validate: func(raw string) (string, []string, error) { return `D:\pilot\config.office.yaml`, nil, nil },
		Save:     func(alias, path string) error { return errors.New(`alias "home" is already used`) },
	})
	m = typeText(t, m, "config.office.yaml")
	m, _ = press(t, m, "enter")
	m = typeText(t, m, "home")
	m, msg := press(t, m, "enter")
	if msg != nil {
		t.Fatalf("a rejected alias must not start anything, got %v", msg)
	}
	if m.mode != pickerModeAlias || m.statusKind != 3 {
		t.Fatalf("mode = %v status kind = %d, want the alias prompt with an error", m.mode, m.statusKind)
	}
}

func TestPickerKnownFileSkipsTheAliasStep(t *testing.T) {
	saved := false
	m := testPicker(t, StartupPicker{
		Validate: func(raw string) (string, []string, error) { return `D:\pilot\config.ru-exit.yaml`, nil, nil },
		Save:     func(alias, path string) error { saved = true; return nil },
	})
	m = typeText(t, m, "config.ru-exit.yaml")
	_, msg := press(t, m, "enter")
	if got := doneMsg(t, msg).Path; got != `D:\pilot\config.ru-exit.yaml` {
		t.Fatalf("Path = %q, want the already-registered config", got)
	}
	if saved {
		t.Fatal("an already-registered config must not be re-saved")
	}
}

func TestPickerMissingFileIsRefused(t *testing.T) {
	m := testPicker(t, StartupPicker{
		Choices: []ConfigChoice{{Alias: "ghost", Path: `D:\pilot\gone.yaml`, Missing: true}},
	})
	m, msg := press(t, m, "1")
	if msg != nil {
		t.Fatalf("a missing file must not be selectable, got %v", msg)
	}
	if m.statusKind != 3 {
		t.Fatalf("status kind = %d, want an error", m.statusKind)
	}
}

func TestPickerCountdownTakesTheDefaultUnattended(t *testing.T) {
	now := time.Now()
	m := newConfigPickerModel(StartupPicker{
		Choices: []ConfigChoice{
			{Alias: "home", Path: `D:\pilot\config.yaml`},
			{Alias: "ru-exit", Path: `D:\pilot\config.ru-exit.yaml`},
		},
		Default: `D:\pilot\config.ru-exit.yaml`,
		Timeout: 20 * time.Second,
	}, now)

	if cmd := m.tick(now.Add(5 * time.Second)); cmd != nil {
		t.Fatal("countdown fired before the deadline")
	}
	if got := m.secondsLeft(now.Add(5 * time.Second)); got != 16 {
		t.Fatalf("secondsLeft = %d, want 16", got)
	}
	cmd := m.tick(now.Add(21 * time.Second))
	if cmd == nil {
		t.Fatal("countdown did not fire after the deadline")
	}
	if got := doneMsg(t, cmd()).Path; got != `D:\pilot\config.ru-exit.yaml` {
		t.Fatalf("countdown started %q, want the default", got)
	}
}

func TestPickerKeypressCancelsTheCountdown(t *testing.T) {
	now := time.Now()
	m := newConfigPickerModel(StartupPicker{
		Choices: []ConfigChoice{{Alias: "home", Path: `D:\pilot\config.yaml`}},
		Timeout: 20 * time.Second,
	}, now)
	m = typeText(t, m, "c")
	if !m.deadline.IsZero() {
		t.Fatal("a keypress must cancel the unattended countdown")
	}
	if cmd := m.tick(now.Add(30 * time.Second)); cmd != nil {
		t.Fatal("cancelled countdown fired anyway")
	}
}

func TestPickerCtrlCQuits(t *testing.T) {
	m := testPicker(t, StartupPicker{})
	_, msg := press(t, m, "ctrl+c")
	if !doneMsg(t, msg).Quit {
		t.Fatal("ctrl+c must request a quit")
	}
}

func TestPickerEscClearsTypedTextOnly(t *testing.T) {
	m := testPicker(t, StartupPicker{})
	m = typeText(t, m, "conf")
	m, msg := press(t, m, "esc")
	if msg != nil {
		t.Fatalf("esc must not start anything, got %v", msg)
	}
	if m.input.Value() != "" {
		t.Fatalf("input = %q, want it cleared", m.input.Value())
	}
}

func TestPickerRenderShowsAliasesNotFileNames(t *testing.T) {
	m := testPicker(t, StartupPicker{Default: `D:\pilot\config.yaml`, Timeout: 20 * time.Second})
	out := m.renderString(120, 40, nil, time.Now())
	for _, want := range []string{"home", "ru-exit", "file>"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered menu is missing %q", want)
		}
	}
	// The focused row's path is the detail line; the other row's file name
	// must not be a row label.
	if strings.Contains(out, "config.ru-exit.yaml") {
		t.Error("rows must be labelled by alias, not by file name")
	}
}
