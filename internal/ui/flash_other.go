//go:build !windows

package ui

// flashAttention is Windows-only (FlashWindowEx). On other platforms this is a
// no-op so the package vets / builds for cross-platform IDE tooling; the
// product itself only runs on Windows.
func flashAttention() {}
