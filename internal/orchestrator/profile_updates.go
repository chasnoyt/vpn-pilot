package orchestrator

// profileUpdates hands one background loop the profile now in effect. It
// holds a single pending value and the latest one wins: a loop busy in a
// probe or a clash_api call may miss the profiles in between, never the last.
// A plain non-blocking send keeps the OLDEST pending value instead, which left
// a guard enforcing a profile the user had already switched away from. nil
// means the loop is not running.
type profileUpdates chan string

func newProfileUpdates() profileUpdates { return make(profileUpdates, 1) }

// push replaces whatever is still pending. It never blocks: it runs on the
// main loop's goroutine, the only sender.
func (u profileUpdates) push(profile string) {
	if u == nil {
		return
	}
	for {
		select {
		case u <- profile:
			return
		default:
		}
		select {
		case <-u: // drop the stale pending profile
		default:
		}
	}
}

// profileFeeds is a set of loops that follow the active profile together.
type profileFeeds []profileUpdates

func (f profileFeeds) push(profile string) {
	for _, u := range f {
		u.push(profile)
	}
}
