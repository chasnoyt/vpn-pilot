//go:build !windows

package ui

func platformTerminalSize() (int, int, bool) {
	return 0, 0, false
}
