package orchestrator

import (
	"context"
	"sync"
	"testing"

	"singbox-watchdog/internal/activator"
)

// The client-down observer hears transitions of the debounced verdict —
// down once after the confirm ticks, up once on the first Up — and nothing
// for steady state or for a client that simply starts Up.
func TestFailClosed_ClientDownObserverHearsTransitionsOnly(t *testing.T) {
	o, act, _, state := fallbackHarness(t, "direct", activator.StateUp)
	var mu sync.Mutex
	var calls []string
	o.SetClientDownObserver(func(client string, down bool) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			calls = append(calls, client+":down")
		} else {
			calls = append(calls, client+":up")
		}
	})
	ctx := context.Background()
	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), calls...)
	}

	o.assertFailClosed(ctx, state)
	o.assertFailClosed(ctx, state)
	if got := snapshot(); len(got) != 0 {
		t.Fatalf("a client that starts Up must not be reported, got %v", got)
	}

	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state) // debounce tick: no verdict change yet
	if got := snapshot(); len(got) != 0 {
		t.Fatalf("one down tick must not be reported (debounce), got %v", got)
	}
	o.assertFailClosed(ctx, state) // confirmed
	o.assertFailClosed(ctx, state) // steady down
	if got := snapshot(); len(got) != 1 || got[0] != "ovpn:down" {
		t.Fatalf("after confirmation calls = %v, want [ovpn:down] exactly once", got)
	}

	act.set(activator.StateUp)
	o.assertFailClosed(ctx, state)
	o.assertFailClosed(ctx, state)
	if got := snapshot(); len(got) != 2 || got[1] != "ovpn:up" {
		t.Fatalf("after recovery calls = %v, want [ovpn:down ovpn:up]", got)
	}
}
