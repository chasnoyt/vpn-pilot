package winproc

// ServiceInfo is the slim subset of Windows service metadata the watchdog
// reads. Status / StartType are PowerShell-compatible strings so downstream
// code (routediag display, doctor checks) can compare without reformatting:
//
//	Status:    "Running" | "Stopped" | "StartPending" | "StopPending" |
//	           "ContinuePending" | "PausePending" | "Paused" | "Unknown"
//	StartType: "Boot" | "System" | "Automatic" | "Manual" | "Disabled" | "Unknown"
type ServiceInfo struct {
	Name        string
	DisplayName string
	Status      string
	StartType   string
}
