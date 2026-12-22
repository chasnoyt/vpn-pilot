//go:build windows

package admin

import "golang.org/x/sys/windows"

// IsElevated reports whether the current process token is elevated by UAC.
func IsElevated() (bool, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false, err
	}
	defer token.Close()
	return token.IsElevated(), nil
}
