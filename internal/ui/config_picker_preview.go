package ui

import (
	"errors"
	"fmt"
	"io"
	"time"
)

// DumpConfigPickerPreview renders the startup config menu to w without running
// a terminal program, so the layout can be reviewed from a plain shell (and in
// CI output). It shows the three states the screen has: the list with a running
// countdown, a rejected file name, and the alias prompt after a file validated.
func DumpConfigPickerPreview(w io.Writer, width, height int) error {
	now := time.Now()
	base := StartupPicker{
		Choices: []ConfigChoice{
			{Alias: "home", Path: `C:\vpn-pilot\config.yaml`, Note: "base config"},
			{Alias: "travel", Path: `C:\vpn-pilot\config.travel.yaml`, Note: "exit-a + exit-b, last run, verified"},
			{Alias: "office", Path: `C:\vpn-pilot\config.office.yaml`, Note: "file is missing", Missing: true},
		},
		Default: `C:\vpn-pilot\config.travel.yaml`,
		Timeout: 10 * time.Second,
		Validate: func(raw string) (string, []string, error) {
			return "", nil, errors.New("config must be a .yaml / .yml file")
		},
	}

	list := newConfigPickerModel(base, now)
	fmt.Fprintln(w, "=== list + countdown ===")
	fmt.Fprintln(w, list.renderString(width, height, nil, now.Add(4*time.Second)))

	rejected := newConfigPickerModel(base, now)
	rejected.deadline = time.Time{} // typing cancels the countdown in the real screen
	rejected.input.SetValue("notes.txt")
	rejected.submitPath("notes.txt")
	fmt.Fprintln(w, "=== rejected input ===")
	fmt.Fprintln(w, rejected.renderString(width, height, nil, now))

	aliasStep := base
	aliasStep.Validate = func(raw string) (string, []string, error) {
		return `C:\vpn-pilot\config.office.yaml`, nil, nil
	}
	alias := newConfigPickerModel(aliasStep, now)
	alias.deadline = time.Time{}
	alias.choices = alias.choices[:2] // office not registered yet in this state
	alias.submitPath("config.office.yaml")
	fmt.Fprintln(w, "=== alias prompt ===")
	fmt.Fprintln(w, alias.renderString(width, height, nil, now))
	return nil
}
