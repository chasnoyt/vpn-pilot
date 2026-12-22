package wizard

import "singbox-watchdog/internal/config"

// Config returns the config this wizard edits. Under the B119 ownership
// contract the host hands New a config.Clone of its working copy and adopts
// this pointer back only after a successful save (DoneMsg.Saved); a cancelled
// wizard is simply dropped, and nothing it typed reaches the running config.
func (m *Model) Config() *config.Config {
	if m == nil {
		return nil
	}
	return m.cfg
}
