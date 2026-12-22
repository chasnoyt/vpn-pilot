//go:build !windows

package proxyhealth

// On non-Windows builds we cannot read Windows process resource counts, so the
// native sampler always reports unavailable and Watch degrades to a no-op.
// Kept so the package compiles and the core Guard logic stays testable on dev
// hosts through injected Sampler/PortResolver seams.

func nativeSample(pid uint32) (Sample, bool) { return Sample{}, false }

func nativeResolvePort(port int) (uint32, bool) { return 0, false }
