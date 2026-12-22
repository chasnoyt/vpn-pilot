package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

func TestParseClashVersion(t *testing.T) {
	v, err := parseClashVersion([]byte(`{"version":"1.11.15"}`))
	if err != nil {
		t.Fatal(err)
	}
	if v != "1.11.15" {
		t.Errorf("got %q", v)
	}
}

func TestParseClashVersion_Missing(t *testing.T) {
	v, err := parseClashVersion([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if v != "" {
		t.Errorf("expected empty version when missing, got %q", v)
	}
}

func TestParseConnections_Empty(t *testing.T) {
	conns, up, down, err := parseConnections(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 0 || up != 0 || down != 0 {
		t.Fatalf("want empty, got conns=%v up=%d down=%d", conns, up, down)
	}
}

func TestParseConnections_OneRow(t *testing.T) {
	body := []byte(`{
		"downloadTotal": 5000,
		"uploadTotal": 1000,
		"connections": [
			{
				"id": "abc",
				"metadata": {
					"network": "tcp",
					"type": "Mixed",
					"sourceIP": "127.0.0.1",
					"sourcePort": "12345",
					"destinationIP": "1.1.1.1",
					"destinationPort": "443",
					"host": "cloudflare.com",
					"process": "chrome.exe"
				},
				"upload": 100,
				"download": 500,
				"start": "2026-05-08T07:00:00Z",
				"chains": ["karing"],
				"rule": "domain_suffix",
				"rulePayload": "cloudflare.com"
			}
		]
	}`)
	conns, up, down, err := parseConnections(body)
	if err != nil {
		t.Fatal(err)
	}
	if up != 1000 || down != 5000 {
		t.Errorf("totals up=%d down=%d", up, down)
	}
	if len(conns) != 1 {
		t.Fatalf("want 1 conn, got %d", len(conns))
	}
	c := conns[0]
	if c.ID != "abc" || c.Process != "chrome.exe" || c.Host != "cloudflare.com" {
		t.Errorf("bad metadata: %+v", c)
	}
	if c.Upload != 100 || c.Download != 500 {
		t.Errorf("bytes: %+v", c)
	}
	if c.Outbound() != "karing" {
		t.Errorf("outbound: %q", c.Outbound())
	}
	if c.Rule != "domain_suffix" || c.RulePayload != "cloudflare.com" {
		t.Errorf("rule: %+v", c)
	}
}

func TestClashConn_OutboundEmpty(t *testing.T) {
	c := ClashConn{}
	if c.Outbound() != "" {
		t.Errorf("empty chains should yield empty outbound")
	}
}

// Supervisor-owned selectors (hot profile switch, fail-closed routing) sit in
// the chain next to the client they wrap. Attribution must look past them at
// the underlay, whichever end sing-box put it at — otherwise every per-client
// panel would report traffic against a wrapper tag instead of a VPN client.
func TestClashConn_OutboundLooksPastPilotSelectors(t *testing.T) {
	cases := []struct {
		name   string
		chains []string
		want   string
	}{
		{"selector first", []string{"pilot-via-karing", "karing"}, "karing"},
		{"selector last", []string{"karing", "pilot-via-karing"}, "karing"},
		{"nested selectors", []string{"pilot-egress", "pilot-via-karing", "karing"}, "karing"},
		{"plain client", []string{"karing"}, "karing"},
		{"direct", []string{"direct"}, "direct"},
		// Traffic parked on `block` while the underlay is down: the chain has a
		// real answer, and it is not the wrapper.
		{"blocked", []string{"pilot-via-karing", "block"}, "block"},
		// Nothing but wrappers: fall back rather than claim "no outbound".
		{"selectors only", []string{"pilot-via-karing"}, "pilot-via-karing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := ClashConn{Chains: tc.chains}
			if got := c.Outbound(); got != tc.want {
				t.Errorf("Outbound() = %q, want %q (chains %v)", got, tc.want, tc.chains)
			}
		})
	}
}

func TestProcessNameFromMetadata_FallsBackToProcessPathBasename(t *testing.T) {
	// Sing-box emits processPath (full Windows path) instead of process —
	// without the fallback the TUI showed PROC=- for every row even though
	// JSON clearly carried processPath=C:\...\app.exe.
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "processPath windows full path",
			body: `{"connections":[{"id":"x","metadata":{"processPath":"C:\\Users\\Alice\\AppData\\Local\\ExampleApp\\app.exe"},"upload":1,"download":1}]}`,
			want: "app.exe",
		},
		{
			name: "processPath POSIX path",
			body: `{"connections":[{"id":"x","metadata":{"processPath":"/usr/local/bin/some-app"},"upload":1,"download":1}]}`,
			want: "some-app",
		},
		{
			name: "process beats processPath when both present",
			body: `{"connections":[{"id":"x","metadata":{"process":"basename.exe","processPath":"C:\\full\\path\\different.exe"},"upload":1,"download":1}]}`,
			want: "basename.exe",
		},
		{
			name: "neither populated → empty",
			body: `{"connections":[{"id":"x","metadata":{},"upload":1,"download":1}]}`,
			want: "",
		},
		{
			name: "processPath without separator → returned verbatim",
			body: `{"connections":[{"id":"x","metadata":{"processPath":"app"},"upload":1,"download":1}]}`,
			want: "app",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conns, _, _, err := parseConnections([]byte(tc.body))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(conns) != 1 {
				t.Fatalf("want 1 conn, got %d", len(conns))
			}
			if conns[0].Process != tc.want {
				t.Errorf("Process = %q, want %q", conns[0].Process, tc.want)
			}
		})
	}
}

func TestAggregateByOutbound(t *testing.T) {
	conns := []ClashConn{
		{Chains: []string{"karing"}, Upload: 10, Download: 90},
		{Chains: []string{"karing"}, Upload: 5, Download: 5},
		{Chains: []string{"ac-corp"}, Upload: 1, Download: 1},
		{Chains: []string{}, Upload: 100, Download: 100},
	}
	got := AggregateByOutbound(conns)
	if got["karing"] != 110 {
		t.Errorf("karing total: %d, want 110", got["karing"])
	}
	if got["ac-corp"] != 2 {
		t.Errorf("ac-corp total: %d, want 2", got["ac-corp"])
	}
	if _, has := got[""]; has {
		t.Errorf("empty outbound should be excluded")
	}
}

func TestNewClashClient_Disabled(t *testing.T) {
	disabled := false
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{Enabled: &disabled, URL: "http://127.0.0.1:9090"},
	}
	if c := NewClashClient(cfg); c != nil {
		t.Fatalf("disabled cfg should yield nil client, got %+v", c)
	}
}

func TestNewClashClient_NoURL(t *testing.T) {
	cfg := &config.Config{ClashAPI: config.ClashAPI{}}
	if c := NewClashClient(cfg); c != nil {
		t.Fatalf("empty URL should yield nil client, got %+v", c)
	}
}

func TestNewClashClient_NormalizesURL(t *testing.T) {
	cfg := &config.Config{ClashAPI: config.ClashAPI{URL: "127.0.0.1:9090/"}}
	c := NewClashClient(cfg)
	if c == nil {
		t.Fatalf("expected client")
	}
	if c.BaseURL != "http://127.0.0.1:9090" {
		t.Errorf("BaseURL = %q", c.BaseURL)
	}
}

func TestSnapshot_NilClient(t *testing.T) {
	var c *ClashClient
	snap := c.Snapshot(context.Background())
	if snap.Err == "" {
		t.Errorf("nil client should set Err")
	}
}

func TestSnapshot_EndToEnd(t *testing.T) {
	gotAuth := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/version":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.11.15"}`))
		case "/connections":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"downloadTotal":2,"uploadTotal":1,"connections":[{"id":"x","chains":["karing"],"metadata":{"host":"h"},"upload":1,"download":2}]}`))
		default:
			http.Error(w, "no route", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: srv.URL, Secret: "topsecret"},
	}
	c := NewClashClient(cfg)
	if c == nil {
		t.Fatal("client nil")
	}
	c.HTTP.Timeout = 2 * time.Second

	snap := c.Snapshot(context.Background())
	if snap.Err != "" {
		t.Fatalf("Snapshot err: %s", snap.Err)
	}
	if snap.Version != "1.11.15" {
		t.Errorf("version: %q", snap.Version)
	}
	if snap.UploadTotal != 1 || snap.DownloadTotal != 2 {
		t.Errorf("totals up=%d down=%d", snap.UploadTotal, snap.DownloadTotal)
	}
	if len(snap.Connections) != 1 || snap.Connections[0].Outbound() != "karing" {
		t.Errorf("connections: %+v", snap.Connections)
	}
	if gotAuth != "Bearer topsecret" {
		t.Errorf("auth header: %q", gotAuth)
	}
}

func TestSnapshot_VersionFailureSkipsConnections(t *testing.T) {
	connsCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			http.Error(w, "down", http.StatusInternalServerError)
		case "/connections":
			connsCalled = true
		}
	}))
	t.Cleanup(srv.Close)

	cfg := &config.Config{ClashAPI: config.ClashAPI{URL: srv.URL}}
	c := NewClashClient(cfg)
	snap := c.Snapshot(context.Background())
	if snap.Err == "" {
		t.Errorf("expected Err on version failure")
	}
	if connsCalled {
		t.Errorf("/connections must not be called when /version failed")
	}
}

func TestSnapshot_ConnectionsFailurePreservesVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"version":"1.11.15"}`))
		case "/connections":
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := &config.Config{ClashAPI: config.ClashAPI{URL: srv.URL}}
	c := NewClashClient(cfg)
	snap := c.Snapshot(context.Background())
	if snap.Version != "1.11.15" {
		t.Errorf("version should still be set: %q", snap.Version)
	}
	if snap.Err == "" {
		t.Errorf("expected Err on /connections failure")
	}
	if len(snap.Connections) != 0 {
		t.Errorf("connections should be empty on failure: %+v", snap.Connections)
	}
}

func TestSnapshot_NoSecretNoAuthHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected auth header: %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"version":"1.11.15"}`))
	}))
	t.Cleanup(srv.Close)

	cfg := &config.Config{ClashAPI: config.ClashAPI{URL: srv.URL}}
	c := NewClashClient(cfg)
	_ = c.Snapshot(context.Background())
}

// ---- selector ops (hot profile switching) ----

// selectorTestServer emulates sing-box's clash_api /proxies/<tag> pair:
// GET returns {"now": ...}; PUT {"name": ...} switches it (204).
func selectorTestServer(t *testing.T, initial string, wantAuth string) (*httptest.Server, *string) {
	t.Helper()
	now := initial
	mux := http.NewServeMux()
	mux.HandleFunc("/proxies/pilot-egress", func(w http.ResponseWriter, r *http.Request) {
		if wantAuth != "" && r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"type":"Selector","now":"` + now + `"}`))
		case http.MethodPut:
			var body struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			now = body.Name
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &now
}

func selectorClient(url, secret string) *ClashClient {
	return &ClashClient{
		BaseURL: url,
		Secret:  secret,
		HTTP:    &http.Client{Timeout: 2 * time.Second},
	}
}

func TestSelectorNowAndSwitch(t *testing.T) {
	srv, now := selectorTestServer(t, "ovpn", "")
	c := selectorClient(srv.URL, "")

	got, err := c.SelectorNow(context.Background(), "pilot-egress")
	if err != nil || got != "ovpn" {
		t.Fatalf("SelectorNow = %q, %v; want ovpn", got, err)
	}
	if err := c.SwitchSelector(context.Background(), "pilot-egress", "karing"); err != nil {
		t.Fatalf("SwitchSelector: %v", err)
	}
	if *now != "karing" {
		t.Fatalf("server-side selection = %q, want karing", *now)
	}
	got, err = c.SelectorNow(context.Background(), "pilot-egress")
	if err != nil || got != "karing" {
		t.Fatalf("SelectorNow after switch = %q, %v; want karing", got, err)
	}
}

func TestSelectorOps_SendBearerSecret(t *testing.T) {
	srv, _ := selectorTestServer(t, "ovpn", "Bearer s3cret")
	unauth := selectorClient(srv.URL, "")
	if _, err := unauth.SelectorNow(context.Background(), "pilot-egress"); err == nil {
		t.Fatal("SelectorNow without secret must fail against a secret-protected API")
	}
	if err := unauth.SwitchSelector(context.Background(), "pilot-egress", "karing"); err == nil {
		t.Fatal("SwitchSelector without secret must fail against a secret-protected API")
	}
	auth := selectorClient(srv.URL, "s3cret")
	if _, err := auth.SelectorNow(context.Background(), "pilot-egress"); err != nil {
		t.Fatalf("SelectorNow with secret: %v", err)
	}
	if err := auth.SwitchSelector(context.Background(), "pilot-egress", "karing"); err != nil {
		t.Fatalf("SwitchSelector with secret: %v", err)
	}
}

func TestSwitchSelector_HTTPErrorSurfaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no such proxy", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	c := selectorClient(srv.URL, "")
	if err := c.SwitchSelector(context.Background(), "pilot-egress", "karing"); err == nil {
		t.Fatal("expected error for HTTP 404")
	}
}
