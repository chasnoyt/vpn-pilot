package config

import (
	"strings"
	"testing"
)

func TestValidateRouteMatch_AcceptsValidFields(t *testing.T) {
	cases := []RouteMatch{
		{},                                                                                     // empty — legacy rules with no B55a fields
		{Network: []string{"tcp"}},                                                              // single network
		{Network: []string{"tcp", "udp"}},                                                       // both
		{Port: []int{443}},                                                                      // single port
		{Port: []int{1, 65535}},                                                                 // boundary ports
		{PortRange: []string{"8000:8100"}},                                                      // bounded range
		{PortRange: []string{"49152:"}},                                                         // open-ended hi
		{PortRange: []string{":1024"}},                                                          // open-ended lo
		{Network: []string{"udp"}, Port: []int{443}, PortRange: []string{"50000:50010"}},        // combo
		{DomainSuffix: []string{"dns.google"}, Port: []int{443}, Network: []string{"tcp"}},      // canonical DoH
	}
	for i, m := range cases {
		if err := validateRouteMatch(0, m); err != nil {
			t.Errorf("case %d %+v: unexpected error %v", i, m, err)
		}
	}
}

func TestValidateRouteMatch_RejectsInvalidFields(t *testing.T) {
	cases := []struct {
		name string
		m    RouteMatch
		want string // substring of expected error message
	}{
		{"network typo", RouteMatch{Network: []string{"TCP"}}, `must be "tcp" or "udp"`},
		{"network unknown", RouteMatch{Network: []string{"icmp"}}, `must be "tcp" or "udp"`},
		{"port zero", RouteMatch{Port: []int{0}}, "must be 1..65535"},
		{"port too large", RouteMatch{Port: []int{70000}}, "must be 1..65535"},
		{"port negative", RouteMatch{Port: []int{-1}}, "must be 1..65535"},
		{"range no colon", RouteMatch{PortRange: []string{"80100"}}, `missing ":" separator`},
		{"range both empty", RouteMatch{PortRange: []string{":"}}, "both bounds empty"},
		{"range lo > hi", RouteMatch{PortRange: []string{"9000:8000"}}, "lo 9000 > hi 8000"},
		{"range non-int", RouteMatch{PortRange: []string{"abc:100"}}, `is not an integer`},
		{"range hi non-int", RouteMatch{PortRange: []string{"100:xyz"}}, `is not an integer`},
		{"range hi over", RouteMatch{PortRange: []string{"100:70000"}}, "must be 1..65535"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRouteMatch(0, tc.m)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestValidate_RoutingRulesMatch_RejectsBadFields(t *testing.T) {
	// End-to-end: bad B55a value in YAML must surface as a friendly config
	// error from Validate (not as a sing-box FATAL at startup).
	body := `
version: 1
profiles:
  default: [direct-only]
default_profile: default
clients:
  direct-only:
    run_by: master
    type: proxy
    kind: karing
    port: 7890
    path: C:\\Tools\\karing.exe
routing:
  default: direct
  rules:
    - match:
        domain_suffix: [dns.google]
        port: [99999]
      outbound: block
singbox:
  config_mode: auto
`
	path := writeYAML(t, body)
	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected validation error for port=99999")
	}
	if !strings.Contains(err.Error(), "routing.rules[0].match.port") {
		t.Errorf("error %q does not point to the offending field", err.Error())
	}
}
