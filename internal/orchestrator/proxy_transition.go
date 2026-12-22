package orchestrator

import (
	"sync"
	"time"
)

const proxyTransitionGrace = 10 * time.Second

type proxyTransitionTracker struct {
	mu      sync.Mutex
	untilBy map[string]time.Time
}

func newProxyTransitionTracker() *proxyTransitionTracker {
	return &proxyTransitionTracker{untilBy: map[string]time.Time{}}
}

func (t *proxyTransitionTracker) mark(client string, now time.Time) {
	if t == nil || client == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	until := now.Add(proxyTransitionGrace)
	if current := t.untilBy[client]; current.After(until) {
		return
	}
	t.untilBy[client] = until
}

func (t *proxyTransitionTracker) active(client string, now time.Time) bool {
	if t == nil || client == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.untilBy[client]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(t.untilBy, client)
		return false
	}
	return true
}
