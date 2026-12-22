//go:build !windows

package ui

func prepareTerminalForTUI() TerminalDiagnostics {
	return TerminalDiagnostics{
		InputCPAfter:  utf8CodePage,
		OutputCPAfter: utf8CodePage,
	}
}
