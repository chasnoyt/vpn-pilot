//go:build !windows

package regwatch

import (
	"context"
	"errors"
)

// RegistryKey on non-Windows is `uintptr`, a no-op placeholder. The
// golang.org/x/sys/windows/registry package is Windows-only, so this
// alias lets source.go (where Spec lives) compile on every GOOS while
// keeping the on-Windows alias bit-compatible with registry.Key
// (which is itself a uintptr-based handle type).
type RegistryKey = uintptr

// nativeSource on non-Windows always falls back. The package is
// Windows-only at runtime; this stub exists so non-Windows builds
// (CI lint, dev hosts) compile and the orchestration around regwatch
// can be exercised in isolation.
type nativeSource struct{}

// Watch always returns FellBack(true) on non-Windows so callers
// degrade to polling immediately without runtime panics.
func (nativeSource) Watch(ctx context.Context, spec Spec) (<-chan struct{}, FellBack, error) {
	return nil, FellBack(true), errors.New("regwatch: not supported on this platform")
}
