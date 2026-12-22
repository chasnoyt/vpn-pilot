package routingmaster

import "singbox-watchdog/internal/config"

// Config returns the config this editor works on. Under the B119 ownership
// contract the host passes New a config.Clone of its working copy and adopts
// this pointer back only after a successful save (DoneMsg.Saved); on cancel
// or save failure the host keeps its own copy and this one is dropped.
func (m *Model) Config() *config.Config {
	if m == nil {
		return nil
	}
	return m.cfg
}
