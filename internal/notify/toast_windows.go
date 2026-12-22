//go:build windows

package notify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"singbox-watchdog/internal/boundedexec"
)

// toastTimeout bounds the helper. A notification that has not been handed to
// the shell within this window is not worth waiting for.
const toastTimeout = 15 * time.Second

// toastAppID is the shell identity the notification is shown under. Windows
// requires a registered AppUserModelID; the in-box Windows PowerShell entry is
// the standard borrowed identity for tools that ship no Start menu shortcut of
// their own, which is exactly our case.
const toastAppID = `{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`

// toastScript builds a ToastText02 (bold title + one body line) and shows it.
// Title and body arrive through the environment, never through the command
// line: they carry process names and messages, and interpolating those into a
// PowerShell string would be an injection waiting to happen.
const toastScript = `
$ErrorActionPreference = 'Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]
$tpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $tpl.GetElementsByTagName('text')
$t.Item(0).AppendChild($tpl.CreateTextNode($env:PILOT_TOAST_TITLE)) | Out-Null
$t.Item(1).AppendChild($tpl.CreateTextNode($env:PILOT_TOAST_BODY)) | Out-Null
$toast = New-Object Windows.UI.Notifications.ToastNotification $tpl
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:PILOT_TOAST_APPID).Show($toast)
`

// windowsPowerShell returns the in-box Windows PowerShell 5.1 path.
//
// NOT sysexe.Path("powershell"): that prefers pwsh 7 where available, and the
// WinRT projection this script needs does not exist there — pwsh answers
// "Unable to find type [Windows.UI.Notifications.ToastNotificationManager]".
// The toast API is one of the few places where 5.1 is required rather than
// merely acceptable.
func windowsPowerShell() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, `System32\WindowsPowerShell\v1.0\powershell.exe`)
}

// Desktop returns a Notifier that shows a Windows toast. Failures are silent
// by design: the caller has already written the same finding to the log, and a
// notification that could not be shown must never become an incident of its
// own.
func Desktop() Notifier {
	shell := windowsPowerShell()
	if _, err := os.Stat(shell); err != nil {
		return Nop
	}
	// The helper is spawned in the background: showing a toast costs a
	// PowerShell start-up, and the caller is a watch loop that must not wait
	// on a shell. Asynchrony lives here rather than at the call site so the
	// callers stay synchronous and testable.
	return func(title, body string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), toastTimeout)
			defer cancel()

			cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", toastScript)
			cmd.Env = append(os.Environ(),
				"PILOT_TOAST_TITLE="+title,
				"PILOT_TOAST_BODY="+body,
				"PILOT_TOAST_APPID="+toastAppID,
			)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = boundedexec.Run(ctx, cmd)
		}()
	}
}
