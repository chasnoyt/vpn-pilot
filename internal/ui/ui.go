package ui

import (
	"context"
	"errors"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/probe"
)

const logSendBatchCap = 64

// StartupAlert is a high-priority message rendered as a large dashboard box
// before runtime panels. It is for environment problems known before the
// orchestrator starts, such as missing Administrator elevation.
type StartupAlert struct {
	Title string
	Lines []string
	Error bool
}

// Run renders the TUI until the user quits or ctx is cancelled. It drains
// bus.Events / bus.Logs into the program via tea.Program.Send, so the model
// stays pure and data flows one-way.
//
// profileClients maps every declared profile name to its ordered ClientRow
// slice. activeProfile names the profile currently in effect (a key into the
// map). Pass an empty string + nil map for the legacy single-process config
// shape.
//
// initialFindings seeds the Config checks panel with the pre-flight doctor
// snapshot; nil/empty means the panel stays hidden until a ConfigChecked
// event arrives.
//
// cfg + cfgPath are the live config and its on-disk location; the wizard
// sub-model (opened via [w]) needs both to render the review step and to
// write the backup + new file. Pass nil / "" to disable the wizard hotkey
// (useful for headless-style callers that still want the TUI for some
// reason).
func Run(
	ctx context.Context,
	bus *events.Bus,
	cmds *events.Commands,
	maxRestarts int,
	activeProfile string,
	profileClients map[string][]ClientRow,
	initialFindings []events.ConfigFinding,
	startupAlerts []StartupAlert,
	cfg *config.Config,
	cfgPath string,
	firstStartInit bool,
	picker *StartupPicker,
) error {
	EnsureTerminalForTUI()
	restoreWindowTitle := beginWindowTitleSession(windowTitleText)
	defer restoreWindowTitle()
	m := newModelWithProfiles(maxRestarts, activeProfile, profileClients, cmds.In)
	m.ensureRuntimeState()
	m.frame.enablePacing()
	if width, height, ok := initialTerminalSize(); ok {
		m.width, m.height = width, height
		m.rebuildLogView()
	}
	m.configFindings = initialFindings
	m.startupAlerts = startupAlerts
	m.cfg = cfg
	m.cfgPath = cfgPath
	m.autoLiveAdd = true
	m.SetClashClient(probe.NewClashClient(cfg))
	if firstStartInit {
		m.firstStart = newFirstStartModel()
		m.systemScanBusy = true // Init launches the discovery needed by selection.
		m.firstStart.setRows(m.systemClients, m.systemScanBusy)
		m.startupPhase = loaderPhaseRunning
	}
	// Startup config menu (see config_picker.go). Mutually exclusive with the
	// first-start screen: a fresh install has nothing to choose between yet,
	// and the supervisor enables only one of the two gates.
	if picker != nil && len(picker.Choices) > 0 && !firstStartInit {
		m.configPicker = newConfigPickerModel(*picker, time.Now())
		m.startupPhase = loaderPhaseRunning
	}
	// AltScreen is declared by model.View() now (v2 moved it from program
	// options to declarative View fields). Mouse reporting stays disabled so
	// Windows Terminal can handle ordinary text selection and copy.
	p := tea.NewProgram(m, tea.WithContext(ctx))

	go func() {
		for {
			select {
			case <-ctx.Done():
				p.Quit()
				return
			case e := <-bus.Events:
				p.Send(eventMsg(e))
			case <-bus.State.Changed():
				// B124: the authoritative latest of every state key. Events
				// may have dropped any of them; the snapshot cannot.
				p.Send(stateBoardMsg(bus.State.Snapshot()))
			case l := <-bus.Logs:
				p.Send(logBatchMsg(drainLogBatch(bus, l)))
			}
		}
	}()

	_, err := p.Run()
	if errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		return nil
	}
	if errors.Is(err, tea.ErrInterrupted) {
		return nil
	}
	return err
}

func drainLogBatch(bus *events.Bus, first events.LogEntry) []events.LogEntry {
	batch := make([]events.LogEntry, 0, logSendBatchCap)
	batch = append(batch, first)
	for len(batch) < logSendBatchCap {
		select {
		case l := <-bus.Logs:
			batch = append(batch, l)
		default:
			return batch
		}
	}
	return batch
}
