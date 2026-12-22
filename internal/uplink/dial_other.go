//go:build !windows

package uplink

import (
	"context"
	"errors"
	"time"
)

// ErrProbeUnsupported means the pinned probe could not be set up at all, so
// its silence says nothing about the uplink.
var ErrProbeUnsupported = errors.New("uplink: pinned probe unsupported")

// dialPinned has no interface pin off Windows; the reach layer stays silent
// and the verdict rests on the link layer alone.
func dialPinned(context.Context, uint32, string, time.Duration) error {
	return ErrProbeUnsupported
}
