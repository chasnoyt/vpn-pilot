package main

import (
	"reflect"
	"testing"
)

// The route probe set comes from the snapshot, not from a list in the tool:
// explicit targets first, then NRPT and adapter DNS servers, then the TUN DNS
// and one public resolver; IPv6, loopback and garbage are dropped, repeats once.
func TestRouteTargets_FromSnapshot(t *testing.T) {
	snap := snapshot{
		NRPTRules: []nrptRule{{Namespace: []string{".corp.example"}, NameServers: []string{"10.0.0.53", "fe80::1"}}},
		Adapters: []adapterInfo{
			{Name: "Wi-Fi", DNSv4: []string{"192.168.1.1", "10.0.0.53"}},
			{Name: "Loopback", DNSv4: []string{"127.0.0.1"}},
		},
	}
	got := routeTargets(snap, []string{" 198.51.100.7 ", "", "not-an-ip", "1.1.1.1"})
	want := []string{"198.51.100.7", "1.1.1.1", "10.0.0.53", "192.168.1.1", "172.19.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routeTargets = %v, want %v", got, want)
	}
}

func TestRouteTargets_EmptySnapshotKeepsBaseline(t *testing.T) {
	got := routeTargets(snapshot{}, []string{""})
	want := []string{"172.19.0.2", "1.1.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routeTargets = %v, want %v", got, want)
	}
}
