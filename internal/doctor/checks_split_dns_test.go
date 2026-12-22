package doctor

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

func TestDoctorSplitDNSAnswers(t *testing.T) {
	private := netip.MustParseAddr("10.20.30.40")
	public := netip.MustParseAddr("203.0.113.40")
	notFound := &net.DNSError{IsNotFound: true}
	for _, tc := range []struct {
		name          string
		windows       []netip.Addr
		windowsErr    error
		pilotErr      error
		wantInWarning string
	}{
		{name: "public resolver answered", windows: []netip.Addr{public}, wantInWarning: public.String()},
		{name: "public resolver has no record", windowsErr: notFound, wantInWarning: "no address"},
		{name: "correct corporate resolution", windows: []netip.Addr{private}},
		{name: "rotating private address", windows: []netip.Addr{netip.MustParseAddr("10.20.30.41")}},
		{name: "Windows timeout", windowsErr: context.DeadlineExceeded},
		{name: "Pilot has no record", windowsErr: notFound, pilotErr: notFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const host = "portal.corp.example."
			cfg := happyAutoConfig()
			cfg.DNS = config.DNS{
				Servers: []config.DNSServer{{Tag: "corp", Address: "10.20.30.53", Detour: "via:ac-corp"}},
				Rules:   []config.DNSRule{{DomainSuffix: []string{".corp.example"}, Server: "corp"}},
			}
			cfg.Probes.Access.Corporate.URLs = []string{"https://" + host + "/health"}
			sys := stubSystem()
			sys.SplitDNSLookup = func(_ context.Context, name, endpoint string) ([]netip.Addr, error) {
				if name != host {
					t.Errorf("queried %q, want %q", name, host)
				}
				if endpoint == "" {
					return tc.windows, tc.windowsErr
				}
				if endpoint != "172.19.0.2:53" {
					t.Errorf("Pilot endpoint = %q", endpoint)
				}
				if tc.pilotErr != nil {
					return nil, tc.pilotErr
				}
				return []netip.Addr{private}, nil
			}

			var findings []Finding
			for _, finding := range Run(cfg, sys, "") {
				if finding.Field == splitDNSField {
					findings = append(findings, finding)
				}
			}
			if tc.wantInWarning == "" {
				if len(findings) != 0 {
					t.Fatalf("unexpected split-DNS finding: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].Level != LevelWarn {
				t.Fatalf("want one split-DNS warning, got %+v", findings)
			}
			for _, want := range []string{host, tc.wantInWarning, private.String(), "172.19.0.2:53"} {
				if !strings.Contains(findings[0].Message, want) {
					t.Errorf("finding omits %q: %+v", want, findings[0])
				}
			}
		})
	}
}

func TestSplitDNSNames(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.DNS.Rules = []config.DNSRule{
		{DomainSuffix: []string{".corp.example", "corp2.example"}},
		{}, // catch-all shadows the following DNS rule
		{DomainSuffix: []string{"shadowed.example"}},
	}
	cfg.AccessGroups = map[string]config.AccessGroup{
		"apps": {Domains: []string{".apps.example"}, DNS: config.AccessGroupDNS{Servers: []string{"10.20.30.53"}}},
	}
	cfg.Probes.Access.Corporate = config.ProbeCorporateAccess{
		URLs:    []string{"https://PORTAL.corp.example.:8443/health", "https://outside.example/"},
		Domains: []string{"portal.corp.example", "corp.example", "*.corp.example", "wrongcorp.example", "host.shadowed.example"},
	}
	cfg.NRPT.Rules = []config.NRPTRule{{Namespace: "login.corp.example"}, {Namespace: ".unrelated.example"}}
	want := []string{"portal.corp.example.", "login.corp.example.", "corp2.example.", "apps.example."}
	if got := splitDNSNames(cfg); !slices.Equal(got, want) {
		t.Fatalf("split-DNS names = %v, want %v", got, want)
	}
}

func TestSplitDNSRequiresActivePilotTUN(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.DNS.Rules = []config.DNSRule{{DomainSuffix: []string{"corp.example"}}}
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter { return nil }
	sys.SplitDNSLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("queried DNS while Pilot TUN was absent")
		return nil, nil
	}
	if got := checkSplitDNS(cfg, sys); len(got) != 0 {
		t.Fatalf("unexpected findings without Pilot TUN: %+v", got)
	}
}

func TestLiveSplitDNSLookupUsesExplicitEndpoint(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	want := netip.MustParseAddr("10.20.30.40")
	go func() {
		var buf [512]byte
		for {
			n, from, err := conn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			// Copy the question without any EDNS additional record. Return an
			// A record for A requests and NOERROR/NODATA for AAAA requests.
			end := 12
			for end < n && buf[end] != 0 {
				end += 1 + int(buf[end])
			}
			if end+5 > n {
				continue
			}
			reply := slices.Clone(buf[:end+5])
			binary.BigEndian.PutUint16(reply[2:4], 0x8180)
			binary.BigEndian.PutUint16(reply[10:12], 0)
			if binary.BigEndian.Uint16(buf[end+1:end+3]) == 1 {
				binary.BigEndian.PutUint16(reply[6:8], 1)
				reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
				addr := want.As4()
				reply = append(reply, addr[:]...)
			}
			_, _ = conn.WriteTo(reply, from)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), splitDNSBudget)
	defer cancel()
	got, err := liveSplitDNSLookup(ctx, "portal.b152.example.", conn.LocalAddr().String())
	if err != nil || !slices.Equal(got, []netip.Addr{want}) {
		t.Fatalf("explicit DNS answer = %v, %v; want %s", got, err, want)
	}
}
