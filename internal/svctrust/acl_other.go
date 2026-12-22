//go:build !windows

package svctrust

import "errors"

func readSecurity(string) (SecurityInfo, error) {
	return SecurityInfo{}, errors.New("file ACLs are only evaluated on Windows")
}

func lookupAccount(s string) string { return s }

// RunningAsLocalSystem is always false off Windows.
func RunningAsLocalSystem() bool { return false }
