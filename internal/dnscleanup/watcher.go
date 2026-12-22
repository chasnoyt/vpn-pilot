package dnscleanup

import (
	"context"
	"fmt"
	"sync"
	"time"

	"singbox-watchdog/internal/process"
)

// watchInterval is the polling cadence for adapter Up/Down transitions
// within this package. We do not piggyback on the activator's watcher
// because activators only run for clients in the active profile; we
// want to monitor every adapter from AdaptersForConfig, including
// inactive ones that the user might still toggle by hand.
const watchInterval = 5 * time.Second

// linkDownGrace is the delay after a LinkDown event before we attempt
// any DNS cleanup. Reason: OpenVPN/Cisco transient reconnect cycles
// look like Up→Down→Up within 5-30 seconds; nuking DNS in the middle
// can break a recovery attempt. Wait 30s; if adapter is still down
// AND DNS is unreachable, then it's a true zombie.
const linkDownGrace = 30 * time.Second

// WatchRuntime spawns one goroutine per adapter that re-snapshots and
// resets DNS whenever the adapter transitions to a non-Up state during
// the watchdog session. Returns when ctx is cancelled (after all
// per-adapter goroutines exit).
//
// LinkUp → no-op (the VPN client will repopulate DNS itself).
// LinkDown → call processAdapterOnce("watcher").
//
// The very first event each watcher emits is the current state — we
// skip it because Acquire has already handled startup snapshot.
func (c *Cleaner) WatchRuntime(ctx context.Context, adapters []string) {
	if elevated, err := c.elevatedFn(); err == nil && !elevated {
		// runtime watcher would just spam warnings — silently no-op
		// (Acquire already logged that we're not elevated)
		return
	}

	var wg sync.WaitGroup
	for _, alias := range adapters {
		if alias == "" {
			continue
		}
		wg.Add(1)
		go c.watchOne(ctx, alias, &wg)
	}
	wg.Wait()
}

func (c *Cleaner) watchOne(ctx context.Context, alias string, wg *sync.WaitGroup) {
	defer wg.Done()

	events := process.WatchAdapterUp(ctx, alias, watchInterval)

	// 2026-05-27 safer-watcher: removed periodic tick. Earlier version
	// re-cleaned every 5s which would fight a VPN client trying to
	// reconnect (constant DNS churn). Now we react ONLY to LinkDown
	// events with a 30s grace period — gives transient flapping time
	// to settle. processAdapterOnce itself runs its DNS-reachability
	// pre-check, so if the tunnel restored mid-grace we won't touch it.
	firstSeen := false
	for {
		select {
		case <-ctx.Done():
			return
		case state, ok := <-events:
			if !ok {
				return
			}
			if !firstSeen {
				// startup-state already covered by Acquire; ignore the
				// synchronous initial publish
				firstSeen = true
				continue
			}
			switch state {
			case process.LinkDown:
				c.log(LevelInfo, fmt.Sprintf("%s [watcher]: adapter %q LinkDown — waiting %s grace before checking", logPrefix, alias, linkDownGrace))
				// Wait grace before evaluating. If adapter comes back
				// up during grace, processAdapterOnce will skip on the
				// Up check anyway — but the explicit grace prevents
				// flooding the log with attempts during fast flap.
				select {
				case <-ctx.Done():
					return
				case <-time.After(linkDownGrace):
				}
				c.processAdapterOnce(ctx, alias, "watcher/LinkDown+grace")
				c.writeLock()
			case process.LinkUp:
				c.log(LevelInfo, fmt.Sprintf("%s [watcher]: adapter %q LinkUp — no-op (VPN client owns DNS)", logPrefix, alias))
			}
		}
	}
}
