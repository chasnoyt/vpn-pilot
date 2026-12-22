//go:build windows

package regwatch

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// testKeyPath is the temp HKCU subkey every test creates+cleans. Kept
// under HKCU so the suite runs unelevated and never collides with
// production registry surface.
const testKeyPath = `Software\VpnPilotRegwatchTest`

// withTempKey creates the test HKCU subkey, runs `fn` against it, then
// deletes the subkey on cleanup. Failures to create return t.Fatalf;
// failures to delete are logged but non-fatal (so test failures still
// surface as test failures, not as cleanup noise).
func withTempKey(t *testing.T, fn func(t *testing.T)) {
	t.Helper()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, testKeyPath, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("create temp HKCU key %q: %v", testKeyPath, err)
	}
	k.Close()
	t.Cleanup(func() {
		if err := registry.DeleteKey(registry.CURRENT_USER, testKeyPath); err != nil {
			t.Logf("cleanup: delete temp HKCU key %q: %v", testKeyPath, err)
		}
	})
	fn(t)
}

// TestNativeSource_FiresOnValueWrite is the happy-path integration: arm
// Watch on the temp key with Filter=LastSet, write a value, expect an
// event within a generous bound. 500ms is the published target; 2s is
// the test bound so a busy CI runner doesn't false-positive.
func TestNativeSource_FiresOnValueWrite(t *testing.T) {
	withTempKey(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		src := Native()
		events, fellBack, err := src.Watch(ctx, Spec{
			Root:   registry.CURRENT_USER,
			Path:   testKeyPath,
			Filter: LastSet,
		})
		if err != nil {
			t.Fatalf("Watch returned err: %v", err)
		}
		if fellBack {
			t.Fatalf("Watch unexpectedly fell back")
		}
		if events == nil {
			t.Fatalf("Watch returned nil events channel")
		}

		// Open for write and set a value; this must trigger LastSet.
		k, err := registry.OpenKey(registry.CURRENT_USER, testKeyPath, registry.SET_VALUE)
		if err != nil {
			t.Fatalf("open temp key for write: %v", err)
		}
		if err := k.SetStringValue("TriggerValue", "1"); err != nil {
			k.Close()
			t.Fatalf("SetStringValue: %v", err)
		}
		k.Close()

		select {
		case _, ok := <-events:
			if !ok {
				t.Fatalf("events channel closed before firing")
			}
			// Pass — event arrived.
		case <-time.After(2 * time.Second):
			t.Fatalf("no event observed within 2s after value write")
		}
	})
}

// TestNativeSource_CtxCancelClosesChannel verifies clean shutdown:
// cancelling ctx closes the events channel within a tight bound.
func TestNativeSource_CtxCancelClosesChannel(t *testing.T) {
	withTempKey(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())

		src := Native()
		events, fellBack, err := src.Watch(ctx, Spec{
			Root:   registry.CURRENT_USER,
			Path:   testKeyPath,
			Filter: LastSet,
		})
		if err != nil {
			t.Fatalf("Watch returned err: %v", err)
		}
		if fellBack {
			t.Fatalf("Watch unexpectedly fell back")
		}

		// Let the watcher reach its WaitForMultipleObjects block.
		time.Sleep(20 * time.Millisecond)

		cancel()

		// Drain any in-flight event then verify close. The contract
		// is "closes after cancel"; intermediate events are allowed
		// (e.g. if the kernel coalesced a write into the same wake).
		deadline := time.After(1 * time.Second)
		for {
			select {
			case _, ok := <-events:
				if !ok {
					return // pass — channel closed
				}
				// Intermediate event; keep draining.
			case <-deadline:
				t.Fatalf("events channel did not close within 1s after ctx-cancel")
			}
		}
	})
}

// TestNativeSource_NonExistentKeyReturnsError verifies the setup-fail
// path: an invalid path returns FellBack(true) + an error immediately,
// so callers degrade to polling without retry storms.
func TestNativeSource_NonExistentKeyReturnsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	src := Native()
	events, fellBack, err := src.Watch(ctx, Spec{
		Root:   registry.CURRENT_USER,
		Path:   `Software\VpnPilotRegwatchTest\NoSuchSubKey_` + fmt.Sprintf("%d", time.Now().UnixNano()),
		Filter: LastSet,
	})
	if err == nil {
		t.Fatalf("expected error for non-existent path; got nil")
	}
	if !fellBack {
		t.Fatalf("expected FellBack(true) on setup error; got false")
	}
	if events != nil {
		t.Fatalf("expected nil events channel on setup error; got non-nil")
	}
}

// TestNativeSource_EmptyFilterRejected verifies callers cannot
// accidentally arm a no-op subscription.
func TestNativeSource_EmptyFilterRejected(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	src := Native()
	_, fellBack, err := src.Watch(ctx, Spec{
		Root:   registry.CURRENT_USER,
		Path:   testKeyPath,
		Filter: 0,
	})
	if err == nil {
		t.Fatalf("expected error for empty Filter; got nil")
	}
	if !fellBack {
		t.Fatalf("expected FellBack(true) on empty Filter; got false")
	}
	if !strings.Contains(err.Error(), "Filter") {
		t.Fatalf("expected Filter-mention in error; got %q", err.Error())
	}
}

// TestNativeSource_NoGoroutineLeak arms Watch, cancels, and verifies
// the goroutine count returns to baseline. Bounded check (+1 slack)
// because the Go runtime may keep helper goroutines warm.
func TestNativeSource_NoGoroutineLeak(t *testing.T) {
	withTempKey(t, func(t *testing.T) {
		before := runtime.NumGoroutine()

		ctx, cancel := context.WithCancel(context.Background())
		src := Native()
		events, fellBack, err := src.Watch(ctx, Spec{
			Root:   registry.CURRENT_USER,
			Path:   testKeyPath,
			Filter: LastSet,
		})
		if err != nil {
			t.Fatalf("Watch err: %v", err)
		}
		if fellBack {
			t.Fatalf("unexpected fallback")
		}

		// Let owner+ctx-watcher goroutines settle.
		time.Sleep(20 * time.Millisecond)

		cancel()

		// Wait for close.
		<-time.After(50 * time.Millisecond)
		drained := false
		for !drained {
			select {
			case _, ok := <-events:
				if !ok {
					drained = true
				}
			case <-time.After(500 * time.Millisecond):
				drained = true
			}
		}

		// Give the runtime time to reap exiting goroutines before
		// counting.
		time.Sleep(50 * time.Millisecond)
		after := runtime.NumGoroutine()
		// Allow +1 slack for runtime jitter; both Watch goroutines
		// should have exited.
		if after > before+1 {
			t.Fatalf("goroutine leak suspected: before=%d after=%d (watch should spawn+reap 2 goroutines)", before, after)
		}
	})
}
