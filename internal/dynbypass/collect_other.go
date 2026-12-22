//go:build !windows

package dynbypass

import "net/netip"

// Non-Windows stubs: the supervisor only targets Windows, but the package
// must compile everywhere the repo's cross-platform tests run.

func CollectResolvers() ([]netip.Addr, error) { return nil, nil }

func CollectClientEndpoints(map[string]bool) ([]Endpoint, error) { return nil, nil }
