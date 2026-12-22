//go:build e2e_windows && windows

// Package routediag E2E test: smoke-runs the real PowerShell snapshot script
// against the live Windows host and asserts the parser still understands the
// cmdlet output. Catches Windows Update breakage (Get-NetRoute / Get-NetIPInterface
// schema drift, ConvertTo-Json shape changes) that no unit test can detect.
//
// No admin required, no state mutated. Build tag keeps it opt-in. Run with:
//
//	go test -tags=e2e_windows ./internal/routediag/...

package routediag

import (
	"context"
	"testing"
	"time"
)

func TestE2E_LiveSnapshotParsesOnRealWindows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	snap, err := LiveSnapshot(ctx, 5*time.Second)
	if err != nil {
		// LiveSnapshot returns best-effort even on partial failure; a hard
		// error here means PowerShell itself failed (missing module, policy,
		// schema break). Surface the raw error so the failure is actionable.
		t.Fatalf("LiveSnapshot failed: %v", err)
	}

	// IPInterfaces is the most reliable signal — every machine has at least
	// loopback. Empty here means the parser swallowed everything.
	if len(snap.IPInterfaces) == 0 {
		t.Fatal("snapshot.IPInterfaces is empty; Get-NetIPInterface output schema may have changed or host CIM access is blocked")
	}

	// Adapters comes from net.Interfaces() + PowerShell enrichment; same idea.
	if len(snap.Adapters) == 0 {
		t.Error("snapshot.Adapters is empty; Get-NetAdapter output schema may have changed")
	}

	// DefaultRoutes can legitimately be empty on a fully-offline box, so this
	// is a soft warning rather than a hard fail. Logged once so a parser
	// regression that silently drops routes still surfaces in CI output.
	if len(snap.DefaultRoutes) == 0 {
		t.Log("warning: no default routes captured — host is offline or Get-NetRoute schema changed")
	}

	// Sanity check on at least one parsed IPInterface: required fields populated.
	if first := snap.IPInterfaces[0]; first.InterfaceAlias == "" || first.InterfaceIndex <= 0 {
		t.Errorf("parsed IPInterface looks empty: %+v", first)
	}
}
