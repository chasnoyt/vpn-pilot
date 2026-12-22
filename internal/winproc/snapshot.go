package winproc

// ProcessInfo is the slim subset of process metadata the watchdog reads. Path
// is best-effort: Windows protects some processes (System, csrss.exe, certain
// elevated services) and OpenProcess returns ACCESS_DENIED — in that case
// Path stays empty. Name is always populated since Toolhelp32 returns it
// without requiring extra access rights.
type ProcessInfo struct {
	PID  uint32
	PPID uint32
	Name string
	Path string
}
