package wizard

import (
	"os"

	"singbox-watchdog/internal/discover"
)

// System abstracts the live-discovery calls the wizard steps make. Kept
// wizard-local (parallel to but distinct from internal/doctor.System) so each
// package can grow its own shape without cross-dependency. Fields are
// function pointers: tests inject fakes by populating only the ones they
// exercise. Production wiring goes through LiveSystem.
type System struct {
	Adapters       func() []discover.Adapter
	ParseSingBox   func(path string) (discover.SingBoxInfo, error)
	FileExists     func(path string) bool
	FindBinaries   func() map[string]discover.Binary
	ListeningPorts func() []discover.Port
}

// LiveSystem wires System to the real discover primitives. Cheap to call —
// the struct only holds function pointers. Adapters/ports stay live, while
// installed binaries come from the one-time startup catalog.
func LiveSystem() System {
	return System{
		Adapters:       discover.Adapters,
		ParseSingBox:   discover.ParseSingBoxConfig,
		FileExists:     fileExists,
		FindBinaries:   discover.StartupBinaries,
		ListeningPorts: discover.ListeningPorts,
	}
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
