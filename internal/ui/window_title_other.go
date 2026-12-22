//go:build !windows

package ui

func beginWindowTitleSessionPlatform(string) func() {
	return func() {}
}
