//go:build windows

package discover

import (
	"golang.org/x/sys/windows/registry"
)

// enumerateRegistryBinaries scans the App Paths and Uninstall registry hives
// directly (HKCU + HKLM, both 64-bit and WOW6432Node). Per-call cost ~5 ms
// for ~10 exe names + ~200 uninstall entries; never spawns PowerShell.
//
// App Paths: per-exe key whose default REG_SZ value is the absolute path.
// Uninstall: subkeys with DisplayName / DisplayIcon / InstallLocation values.
func enumerateRegistryBinaries(exes []string) ([]registryBinaryRow, error) {
	var rows []registryBinaryRow

	appPathsRoots := []struct {
		Root registry.Key
		Sub  string
	}{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\App Paths`},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\App Paths`},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths`},
	}
	for _, root := range appPathsRoots {
		for _, exe := range exes {
			k, err := registry.OpenKey(root.Root, root.Sub+`\`+exe, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			path, _, _ := k.GetStringValue("")
			k.Close()
			if path != "" {
				rows = append(rows, registryBinaryRow{
					Source: "app_paths",
					Exe:    exe,
					Path:   path,
				})
			}
		}
	}

	uninstallRoots := []struct {
		Root registry.Key
		Sub  string
	}{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	}
	for _, root := range uninstallRoots {
		k, err := registry.OpenKey(root.Root, root.Sub, registry.READ)
		if err != nil {
			continue
		}
		names, err := k.ReadSubKeyNames(-1)
		k.Close()
		if err != nil {
			continue
		}
		for _, name := range names {
			sub, err := registry.OpenKey(root.Root, root.Sub+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			displayName, _, _ := sub.GetStringValue("DisplayName")
			displayIcon, _, _ := sub.GetStringValue("DisplayIcon")
			installLocation, _, _ := sub.GetStringValue("InstallLocation")
			sub.Close()
			if displayName == "" {
				continue
			}
			rows = append(rows, registryBinaryRow{
				Source:          "uninstall",
				DisplayName:     displayName,
				DisplayIcon:     displayIcon,
				InstallLocation: installLocation,
			})
		}
	}
	return rows, nil
}
