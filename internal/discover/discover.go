// Package discover inspects the live Windows system to populate and validate
// watchdog configuration: network adapters (with classification), listening
// TCP ports, sing-box config JSON, and known VPN binaries on disk. It is the
// primitives layer — pure data returned as Go slices/structs with no I/O
// concerns beyond what's needed to read the system.
//
// All functions are Windows-focused in behaviour; on non-Windows builds the
// stubs in discover_other.go return empty results so the package still
// compiles for vet/IDE use.
package discover
