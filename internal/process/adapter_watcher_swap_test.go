//go:build windows

package process

import (
	"context"
	"sync/atomic"
	"testing"
)

// fakeAdapterSource is a minimal AdapterSource impl that records whether
// Close was called. Subscribe returns a buffered channel and closes it on
// ctx-cancel so the source itself doesn't leak any goroutines across the
// test. Used by TestConfigureAdapterWatch_ClosesPreviousSource.
type fakeAdapterSource struct {
	closed atomic.Int32
}

func (f *fakeAdapterSource) Subscribe(ctx context.Context, name string, layer Layer) <-chan LinkState {
	out := make(chan LinkState, 4)
	out <- LinkDown
	go func() {
		<-ctx.Done()
		close(out)
	}()
	return out
}

func (f *fakeAdapterSource) Close() error {
	f.closed.Add(1)
	return nil
}

// TestConfigureAdapterWatch_ClosesPreviousSource pins the source-leak fix
// from B81 follow-up: when ConfigureAdapterWatch swaps in a new source, the
// previous source must have Close() invoked. Without the fix the eventSource
// constructed during init() leaks its iphlpapi callback handle + demuxer
// goroutine when run.go calls ConfigureAdapterWatch(cfg...) — the two
// demuxers then compete for events on the process-wide rawCh and silently
// drop half of them (each rawCh value goes to exactly one receiver in Go's
// channel semantics).
//
// We install a fake source via the existing SetDefaultSourceForTest seam,
// then call configureAdapterWatch("poll") (which goes through ipnotify.New
// and produces a real pollingSource — no syscalls, lightweight) and assert
// the fake's Close counter incremented exactly once.
func TestConfigureAdapterWatch_ClosesPreviousSource(t *testing.T) {
	fake := &fakeAdapterSource{}
	restore := SetDefaultSourceForTest(fake)
	defer restore()

	if err := configureAdapterWatch("poll", nil); err != nil {
		t.Fatalf("configureAdapterWatch(poll): %v", err)
	}

	if n := fake.closed.Load(); n != 1 {
		t.Errorf("previous source Close calls = %d, want 1", n)
	}

	// Second swap: the polling source we just installed should also be
	// closed in turn. We can't observe it directly (it's a real
	// *ipnotifyAdapterSource wrapping a *pollingSource whose Close is a
	// no-op returning nil), but we re-run configureAdapterWatch and verify
	// it doesn't panic / error — covering the path where prev.Close()'s
	// nil-error result short-circuits the warn branch.
	if err := configureAdapterWatch("poll", nil); err != nil {
		t.Fatalf("configureAdapterWatch(poll) second call: %v", err)
	}

	// Re-restore the original so we don't leak the polling source the
	// second call installed. SetDefaultSourceForTest's restore func above
	// will write fake back into the package var; we just need to make sure
	// the test cleanup ordering matches.
}
