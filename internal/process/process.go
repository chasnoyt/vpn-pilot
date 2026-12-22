// Package process contains process-management primitives shared by the
// orchestrator and activator packages: a one-shot Runner (runner.go), a
// rolling-window freeze / backoff helper (backoff.go), and OS-specific
// process-tree glue for CTRL_BREAK / Job Objects on Windows and process groups
// elsewhere. None of it knows about sing-box or VPN clients.
package process
