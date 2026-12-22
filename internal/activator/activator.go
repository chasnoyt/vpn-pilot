// Package activator abstracts how a single VPN client is brought up, watched,
// and torn down. Each supported run_by mode (user / master / cli)
// implements the Activator interface and registers itself in Factories.
//
// The orchestrator consumes Activators — it does not know whether a client is
// a long-running child process, a user-launched tray app, or something driven
// through a CLI. That's the whole point of this boundary.
package activator

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// State is the externally visible status of a VPN client, used by the TUI
// and by the orchestrator's scheduling decisions. It's intentionally coarser
// than events.Kind: "is this client's adapter/port available for routing,
// yes/no/coming-up".
type State int

const (
	StateDown State = iota
	StateStarting
	StateUp
	StateDegraded
	StateFrozen
	// StateConfigError applies only to the sing-box activator in auto config
	// mode. The orchestrator (not the activator's own loop) flips the state
	// here when sbgen.Build / applyOverrides / sbgen.Write fails, and clears
	// it on the next successful regeneration + start. Distinct from
	// StateFrozen (rolling-window tripped on a running process) and from a
	// runtime crash (StateDegraded → restart loop): ConfigError means the
	// process never started at all.
	StateConfigError
)

func (s State) String() string {
	switch s {
	case StateDown:
		return "down"
	case StateStarting:
		return "starting"
	case StateUp:
		return "up"
	case StateDegraded:
		return "degraded"
	case StateFrozen:
		return "frozen"
	case StateConfigError:
		return "config-error"
	}
	return "?"
}

// Activator is the contract every client-mode implementation must satisfy.
//
// Start brings the client's routing surface up and returns a channel that closes when
// it degrades (process died, adapter went Down, port stopped
// responding). The channel is the orchestrator's trigger to decide on
// restart/freeze. ctx cancellation means "shut down cleanly"; Start should
// honor it by tearing down and returning nil.
//
// Stop is idempotent and must be safe to call after Start has returned or
// after its degradation channel has closed.
//
// Observe is a snapshot read for the TUI — it must be cheap and lock-free
// (or use sync/atomic). Name is the stable client key from the YAML config.
//
// Hint is the text shown in the TUI "Actions needed" panel when the client
// adapter/port is Down, Degraded or Frozen. It's empty in the happy path. For user
// mode it is almost always set (the whole point is to tell the user what to do);
// for master/cli it's populated only when the activator cannot recover on
// its own (typically the Frozen state).
//
// Restart is a user-initiated "try again now" nudge. For master/cli modes it
// tears down the current attempt and skips the backoff; the failure window is
// NOT bumped. For user mode the orchestrator does not own the
// process so this is a no-op — the user restarts the GUI themselves.
type Activator interface {
	Start(ctx context.Context, log zerolog.Logger, bus *events.Bus) (<-chan struct{}, error)
	Stop(ctx context.Context) error
	Observe() State
	Hint() string
	Name() string
	Restart()
}

// ListenerFlapReporter is the optional seam for activators that watch a local
// proxy port and can report drop->recover cycles absorbed by their recovery
// window. Nobody alerts on a single flap (the listener came back on its own);
// the aggregator behind the sink turns a *rate* of them into one finding. The
// orchestrator type-asserts for this after constructing an activator, so run
// modes that have no listener simply do not implement it.
type ListenerFlapReporter interface {
	SetListenerFlapSink(func(client string, at time.Time, down time.Duration))
}

// Reconnecter is the optional seam for activators that can drop a client's
// live session and build a fresh one on the supervisor's own initiative
// (tunnel-health data-plane recovery). It differs from Restart in two ways:
// it is not a user action, so it never lifts a hold or ends a frozen series,
// and it only acts on an Up client — Reconnect returns false (nothing
// queued) otherwise. run_by=user activators do not implement it: the user
// owns that session.
type Reconnecter interface {
	Reconnect(reason string) bool
}

// Factory constructs an Activator for one client from its config spec and
// orchestrator-wide defaults (timeouts, restart window).
type Factory func(name string, spec config.ClientSpec, defaults config.Supervisor) (Activator, error)

// Factories maps YAML `run_by:` values to their constructors. Run modes register
// themselves via init() in their own files; keep this map as the single
// registration point so adding a run mode is "new file + one init() line".
var Factories = map[string]Factory{}

// New looks up the factory for spec.RunBy and constructs the Activator.
// Unknown run modes are a config error; config.validate() should already have
// caught this, but we return an explicit error as defense in depth.
func New(name string, spec config.ClientSpec, defaults config.Supervisor) (Activator, error) {
	f, ok := Factories[spec.RunBy]
	if !ok {
		return nil, fmt.Errorf("activator: unknown run_by %q for client %q", spec.RunBy, name)
	}
	return f(name, spec, defaults)
}
