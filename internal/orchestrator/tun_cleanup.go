package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/winnet"

	"github.com/rs/zerolog"
)

type cleanupAdapter struct {
	Name                 string `json:"Name"`
	InterfaceDescription string `json:"InterfaceDescription"`
	Status               string `json:"Status"`
	PnPDeviceID          string `json:"PnPDeviceID"`
}

type pnpRemoveKind int

const (
	pnpRemoveSuccess pnpRemoveKind = iota
	pnpRemoveNotFound
	pnpRemoveBusy
	pnpRemoveAccessDenied
	pnpRemoveCommandFailed
)

type pnpRemoveResult struct {
	Kind   pnpRemoveKind
	Output string
	Err    error
}

var (
	netAdapterQueryFn  = queryNetAdaptersExact
	pnpRemoveDeviceFn  = removePnPDevice
	pnpScanDevicesFn   = scanPnPDevices
	ghostWintunQueryFn = queryGhostWintunByName
	tunPresenceFn      = nativeTUNPresence
)

// nativeTUNPresence is the cheap pre-check in front of the two PowerShell
// queries below (Get-NetAdapter -IncludeHidden, Get-PnpDevice), which ran
// before every sing-box start and after every stop although after a clean
// stop there is nothing to find (B159). True when a live interface carries
// the name or a registered connection does (the orphaned-Wintun case, same
// registry key the ghost query matches on). Any doubt — an error — answers
// true, so the full PowerShell path still decides.
func nativeTUNPresence(iface string) bool {
	if _, err := winnet.AdapterStateByAlias(iface); err == nil || !errors.Is(err, winnet.ErrAdapterNotFound) {
		return true
	}
	found, err := winnet.NetConnectionNameExists(iface)
	return err != nil || found
}

// ghostWintunDevice is an orphaned Wintun PnP device whose live NetAdapter
// binding is gone (so Get-NetAdapter can't see it) but whose device instance
// still blocks WintunCreateAdapter. Matched by the unique configured interface
// name resolved through the registry Connection\Name, never by the shared
// "sing-tun Tunnel" PnP FriendlyName (see queryGhostWintunByName / B108).
type ghostWintunDevice struct {
	InstanceID string `json:"InstanceId"`
	Name       string `json:"Name"`
	Status     string `json:"Status"`
}

// cleanupTUN removes a single stale sing-box TUN interface before or after a
// sing-box run. It never touches client TUNs and never wildcard-cleans suffixed
// adapter names; iface is the exact configured interface name.
//
// Absent adapter is a no-op. Ambiguous matches or missing PnP identity are WARN
// and no mutation, because guessing here can remove the wrong network device.
//
// iface == "" is a no-op (cleanup off, or manual config mode without a parseable
// JSON TUN name). Resolution lives in the orchestrator (resolveTUNInterface)
// so this function stays a pure side-effect.
func cleanupTUN(ctx context.Context, iface string, log zerolog.Logger, bus *events.Bus) {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return
	}
	if !tunPresenceFn(iface) {
		return // nothing by this name, live or orphaned: no PowerShell needed
	}
	matches, err := netAdapterQueryFn(ctx, iface)
	if err != nil {
		if isProcessInitFailure(err) {
			// The query child (PowerShell) could not even start — an OS loader
			// failure (STATUS_DLL_INIT_FAILED and friends). On this host that
			// means commit / desktop-heap exhaustion, NOT a permissions problem
			// (the watchdog is already elevated) and NOT a Wintun fault (the
			// query never ran). Telling the operator to "run elevated / recover
			// Wintun" here sends them down the wrong path; report the real
			// condition instead. The next start retries cleanup once the host
			// has memory again — a stale TUN may linger until then.
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("sing-box TUN cleanup skipped for %q: could not spawn the adapter query (%v) — host is out of memory/commit, not an elevation or Wintun fault; a stale TUN may persist until the host frees memory and the next start retries", iface, err))
			return
		}
		logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "",
			fmt.Sprintf("sing-box TUN cleanup query failed for %q: %v; run watchdog elevated or use scripts/recover-karing-tun.ps1 for emergency Wintun recovery", iface, err))
		return
	}
	if len(matches) == 0 {
		// No live NetAdapter by this name — but an abrupt sing-box death (OOM,
		// kill, BSOD) never tore the Wintun adapter down, so it can linger as an
		// orphaned PnP device with the NetAdapter binding gone. Get-NetAdapter
		// can't see it, yet WintunCreateAdapter still collides ("Cannot create a
		// file when that file already exists") → sing-box FATAL + double-start.
		cleanupGhostTUN(ctx, iface, log, bus)
		return
	}
	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("sing-box TUN cleanup found stale adapter %q", iface))
	if len(matches) > 1 {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("sing-box TUN cleanup found %d exact matches for %q; no adapter removed", len(matches), iface))
		return
	}

	adapter := matches[0]
	pnpID := strings.TrimSpace(adapter.PnPDeviceID)
	if pnpID == "" {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("sing-box TUN cleanup cannot remove %q: adapter has no PnPDeviceID; remove it manually from Device Manager if sing-box fails to recreate the TUN", iface))
		return
	}

	removeStaleTUN(ctx, iface, pnpID, log, bus)
}

// cleanupGhostTUN removes an orphaned Wintun TUN that has no live NetAdapter
// binding (the gap that left the 14:11/B106-era double-start: PreStart cleanup
// found 0 NetAdapters yet sing-box still hit "already exists").
//
// B16 safety: the ghost is matched ONLY by the unique configured interface name,
// resolved through the registry Connection\Name — NEVER by the generic
// "sing-tun Tunnel" PnP FriendlyName, which Karing and any other sing-tun-based
// client share. Empty match → no-op (degrades to prior behaviour). Ambiguous
// (>1) → WARN, no mutation. So we can only ever remove sing-box's own TUN.
func cleanupGhostTUN(ctx context.Context, iface string, log zerolog.Logger, bus *events.Bus) {
	ghosts, err := ghostWintunQueryFn(ctx, iface)
	if err != nil {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("sing-box TUN cleanup: orphaned-Wintun scan failed for %q: %v", iface, err))
		return
	}
	if len(ghosts) == 0 {
		return
	}
	if len(ghosts) > 1 {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("sing-box TUN cleanup found %d orphaned Wintun devices named %q; none removed", len(ghosts), iface))
		return
	}
	pnpID := strings.TrimSpace(ghosts[0].InstanceID)
	if pnpID == "" {
		return
	}
	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("sing-box TUN cleanup found orphaned Wintun TUN %q (%s, no live NetAdapter)", iface, pnpID))
	removeStaleTUN(ctx, iface, pnpID, log, bus)
}

// removeStaleTUN removes one TUN device (NetAdapter or orphaned ghost) by its
// PnP device id and maps the pnputil outcome to a severity-appropriate log line.
func removeStaleTUN(ctx context.Context, iface, pnpID string, log zerolog.Logger, bus *events.Bus) {
	result := pnpRemoveDeviceFn(ctx, pnpID)
	switch result.Kind {
	case pnpRemoveSuccess:
		logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("removed stale sing-box TUN adapter %q (%s)", iface, pnpID))
		if err := pnpScanDevicesFn(ctx); err != nil {
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("PnP device scan failed after removing %q: %v", iface, err))
		}
	case pnpRemoveNotFound:
		logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("sing-box TUN adapter %q was already absent during cleanup", iface))
	case pnpRemoveBusy:
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("could not remove stale sing-box TUN adapter %q because the device is busy; sing-box may fail to recreate the TUN: %s", iface, cleanupOutcomeText(result)))
	case pnpRemoveAccessDenied:
		logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "",
			fmt.Sprintf("could not remove stale sing-box TUN adapter %q: access denied; run watchdog elevated or use scripts/recover-karing-tun.ps1 for emergency Wintun recovery: %s", iface, cleanupOutcomeText(result)))
	default:
		logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "",
			fmt.Sprintf("could not remove stale sing-box TUN adapter %q; run watchdog elevated or use scripts/recover-karing-tun.ps1 for emergency Wintun recovery: %s", iface, cleanupOutcomeText(result)))
	}
}

func queryNetAdaptersExact(parent context.Context, name string) ([]cleanupAdapter, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	script := fmt.Sprintf(
		`$rows = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | `+
			`Where-Object { $_.Name -eq '%s' } | `+
			`Select-Object Name,InterfaceDescription,Status,PnPDeviceID); `+
			`$rows | ConvertTo-Json -Compress`,
		psquote.Escape(name),
	)
	cmd := exec.CommandContext(ctx, sysexe.Path("powershell"), "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseCleanupAdapters(out)
}

func parseCleanupAdapters(raw []byte) ([]cleanupAdapter, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var rows []cleanupAdapter
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, err
		}
		return rows, nil
	}
	var row cleanupAdapter
	if err := json.Unmarshal([]byte(trimmed), &row); err != nil {
		return nil, err
	}
	if strings.TrimSpace(row.Name) == "" {
		return nil, nil
	}
	return []cleanupAdapter{row}, nil
}

// queryGhostWintunByName finds orphaned Wintun PnP devices (no live NetAdapter)
// whose adapter name equals iface. The {GUID} in the SWD\Wintun\{GUID} instance
// id is the adapter's InterfaceGuid; the user-facing name lives in the registry
// at Network\{netClass}\{GUID}\Connection\Name. Matching there — not on the
// shared "sing-tun Tunnel" FriendlyName — is what keeps removal scoped to
// sing-box's own TUN (B16: never touch Karing/AmneziaWG/other sing-tun TUNs).
func queryGhostWintunByName(parent context.Context, name string) ([]ghostWintunDevice, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	script := fmt.Sprintf(`$iface='%s'
$net='{4D36E972-E325-11CE-BFC1-08002BE10318}'
$out=@()
Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'SWD\WINTUN\*' } | ForEach-Object {
  $guid=$_.InstanceId.Substring($_.InstanceId.LastIndexOf('\')+1)
  $ck="HKLM:\SYSTEM\CurrentControlSet\Control\Network\$net\$guid\Connection"
  $n=(Get-ItemProperty -Path $ck -Name Name -ErrorAction SilentlyContinue).Name
  if ($n -eq $iface) { $out += [pscustomobject]@{ InstanceId=$_.InstanceId; Name=$n; Status=[string]$_.Status } }
}
$out | ConvertTo-Json -Compress`, psquote.Escape(name))

	cmd := exec.CommandContext(ctx, sysexe.Path("powershell"), "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseGhostWintun(out)
}

func parseGhostWintun(raw []byte) ([]ghostWintunDevice, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var rows []ghostWintunDevice
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, err
		}
		return rows, nil
	}
	var row ghostWintunDevice
	if err := json.Unmarshal([]byte(trimmed), &row); err != nil {
		return nil, err
	}
	if strings.TrimSpace(row.InstanceID) == "" {
		return nil, nil
	}
	return []ghostWintunDevice{row}, nil
}

func removePnPDevice(parent context.Context, pnpID string) pnpRemoveResult {
	pnpID = strings.TrimSpace(pnpID)
	if pnpID == "" {
		return pnpRemoveResult{Kind: pnpRemoveCommandFailed, Err: fmt.Errorf("empty PnPDeviceID")}
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, sysexe.Path("pnputil"), "/remove-device", pnpID)
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err == nil {
		return pnpRemoveResult{Kind: pnpRemoveSuccess, Output: strings.TrimSpace(string(out))}
	}
	output := strings.TrimSpace(string(out))
	if errors.Is(err, exec.ErrNotFound) {
		return pnpRemoveResult{Kind: pnpRemoveCommandFailed, Output: output, Err: err}
	}
	text := strings.ToLower(output + " " + err.Error())
	switch {
	case strings.Contains(text, "not found"),
		strings.Contains(text, "no devices"),
		strings.Contains(text, "не найден"),
		strings.Contains(text, "не удается найти"):
		return pnpRemoveResult{Kind: pnpRemoveNotFound, Output: output, Err: err}
	case strings.Contains(text, "in use"),
		strings.Contains(text, "being used"),
		strings.Contains(text, "open handle"),
		strings.Contains(text, "0x80070643"),
		strings.Contains(text, "занят"),
		strings.Contains(text, "используется"):
		return pnpRemoveResult{Kind: pnpRemoveBusy, Output: output, Err: err}
	case strings.Contains(text, "access is denied"),
		strings.Contains(text, "access denied"),
		strings.Contains(text, "requires elevation"),
		strings.Contains(text, "administrator"),
		strings.Contains(text, "отказано в доступе"):
		return pnpRemoveResult{Kind: pnpRemoveAccessDenied, Output: output, Err: err}
	default:
		return pnpRemoveResult{Kind: pnpRemoveCommandFailed, Output: output, Err: err}
	}
}

func scanPnPDevices(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sysexe.Path("pnputil"), "/scan-devices")
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

// isProcessInitFailure reports whether err came from a child process that could
// not initialize — the OS loader failed before the program ran, so it produced
// no output. The shelled-out query (PowerShell) surfaces this as an NTSTATUS
// exit code when the host is out of commit or desktop heap and CreateProcess
// cannot map the child's DLLs. It is distinct from the script running and
// returning an error: a transient host-resource condition, not an elevation
// problem (the watchdog is already elevated) and not a Wintun fault. Matched
// both structurally (exec.ExitError code) and via the exit-status text Go
// formats, so it survives error wrapping and is testable without a real process.
func isProcessInitFailure(err error) bool {
	if err == nil {
		return false
	}
	// NTSTATUS loader-failure codes: the child never ran.
	const (
		statusNoMemory            = 0xC0000017 // STATUS_NO_MEMORY
		statusCommitmentLimit     = 0xC000012D // STATUS_COMMITMENT_LIMIT
		statusDLLInitFailed       = 0xC0000142 // STATUS_DLL_INIT_FAILED
		statusDLLInitFailedLogoff = 0xC000026B // STATUS_DLL_INIT_FAILED_LOGOFF
	)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		switch uint32(ee.ExitCode()) {
		case statusNoMemory, statusCommitmentLimit, statusDLLInitFailed, statusDLLInitFailedLogoff:
			return true
		}
	}
	s := strings.ToLower(err.Error())
	for _, code := range []string{"0xc0000017", "0xc000012d", "0xc0000142", "0xc000026b"} {
		if strings.Contains(s, code) {
			return true
		}
	}
	return false
}

func cleanupOutcomeText(result pnpRemoveResult) string {
	parts := []string{}
	if result.Err != nil {
		parts = append(parts, result.Err.Error())
	}
	if strings.TrimSpace(result.Output) != "" {
		parts = append(parts, strings.TrimSpace(result.Output))
	}
	if len(parts) == 0 {
		return "no details"
	}
	return strings.Join(parts, ": ")
}
