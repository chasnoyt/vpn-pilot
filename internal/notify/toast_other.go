//go:build !windows

package notify

// Desktop is a no-op off Windows: the pilot's desktop-notification path is
// built on the Windows toast API. Callers need no build tags of their own.
func Desktop() Notifier { return Nop }
