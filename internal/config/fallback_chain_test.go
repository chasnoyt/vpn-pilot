package config

import (
	"strings"
	"testing"
)

func TestLoad_FallbackChain(t *testing.T) {
	const base = `
singbox: {config_mode: auto, path: sing-box.exe}
clients:
  first: {run_by: user, type: proxy, port: 1080, on_down: {outbound: via:second}}
  second: {run_by: user, type: proxy, port: 1081, on_down: {outbound: via:last}}
  last: {run_by: user, type: proxy, port: 1082}
profiles: {work: [first, second, last]}
default_profile: work
routing:
  on_client_down: block
  rules:
    - match: {ip_cidr: [192.0.2.0/24]}
      outbound: via:first
      killswitch: true
`
	for _, tc := range []struct {
		name, last, want string
	}{
		{"proxy", "type: proxy, port: 1082", ""},
		{"tunnel", "type: tunnel, adapter: work", `tunnel client "last"`},
		{"cycle", "type: proxy, port: 1082, on_down: {outbound: via:second}", "cycle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(base, "type: proxy, port: 1082", tc.last, 1)
			if tc.name == "cycle" {
				body = strings.Replace(body, "killswitch: true", "killswitch: false", 1)
			}
			_, _, err := Load(writeYAML(t, body))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
}
