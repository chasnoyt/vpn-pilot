package discover

import (
	"errors"
	"testing"
	"time"
)

func TestParseDNSCache_Empty(t *testing.T) {
	got, err := parseDNSCache(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("want empty, got %v", got)
	}
}

func TestParseDNSCache_Array(t *testing.T) {
	raw := []byte(`[
		{"Name":"cloudflare.com","Data":"104.16.132.229","Type":"A","TTL":300},
		{"Name":"github.com","Data":"140.82.112.3","Type":"A","TTL":60}
	]`)
	got, err := parseDNSCache(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2, got %d: %+v", len(got), got)
	}
	if got[0].Name != "cloudflare.com" || got[0].Data != "104.16.132.229" || got[0].Type != "A" || got[0].TTL != 300 {
		t.Errorf("row 0: %+v", got[0])
	}
}

func TestParseDNSCache_Single(t *testing.T) {
	raw := []byte(`{"Name":"example.com","Data":"93.184.216.34","Type":"A","TTL":120}`)
	got, err := parseDNSCache(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1, got %d", len(got))
	}
	if got[0].Name != "example.com" || got[0].TTL != 120 {
		t.Errorf("got %+v", got[0])
	}
}

func TestParseDNSCache_NumericType(t *testing.T) {
	raw := []byte(`[{"Name":"foo.local","Data":"::1","Type":28,"TTL":600}]`)
	got, err := parseDNSCache(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Type != "AAAA" {
		t.Errorf("type 28 should map to AAAA, got %q", got[0].Type)
	}
}

func TestParseDNSCache_StringTTL(t *testing.T) {
	raw := []byte(`[{"Name":"a","Data":"1.2.3.4","Type":"A","TTL":"42"}]`)
	got, err := parseDNSCache(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].TTL != 42 {
		t.Errorf("string TTL: %d", got[0].TTL)
	}
}

func TestParseDNSCache_SkipEmptyName(t *testing.T) {
	raw := []byte(`[{"Name":"","Data":"x","Type":"A","TTL":1},{"Name":"ok","Data":"x","Type":"A","TTL":1}]`)
	got, err := parseDNSCache(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "ok" {
		t.Errorf("got %+v", got)
	}
}

func TestDNSCacheTypeString(t *testing.T) {
	cases := map[string]struct {
		in   any
		want string
	}{
		"string passthrough": {"CNAME", "CNAME"},
		"int 1 → A":          {float64(1), "A"},
		"int 28 → AAAA":      {float64(28), "AAAA"},
		"int 12 → PTR":       {float64(12), "PTR"},
		"int unknown → ''":   {float64(999), ""},
		"nil":                {nil, ""},
	}
	for name, tc := range cases {
		if got := dnsCacheTypeString(tc.in); got != tc.want {
			t.Errorf("%s: got %q want %q", name, got, tc.want)
		}
	}
}

func TestCoerceTTL(t *testing.T) {
	if coerceTTL(float64(99)) != 99 {
		t.Errorf("float")
	}
	if coerceTTL("0") != 0 {
		t.Errorf("string zero")
	}
	if coerceTTL(float64(-5)) != 0 {
		t.Errorf("negative should clamp to 0")
	}
	if coerceTTL("12abc") != 0 {
		t.Errorf("malformed string should be 0")
	}
	if coerceTTL(nil) != 0 {
		t.Errorf("nil should be 0")
	}
}

func TestDNSCache_StubFailure(t *testing.T) {
	orig := dnsCacheFn
	t.Cleanup(func() { dnsCacheFn = orig })
	dnsCacheFn = func(_ time.Duration) ([]DNSCacheEntry, error) {
		return nil, errors.New("powershell missing")
	}
	if got := DNSCache(); got != nil {
		t.Errorf("failure should yield nil, got %v", got)
	}
}

func TestDNSCache_StubSuccess(t *testing.T) {
	orig := dnsCacheFn
	t.Cleanup(func() { dnsCacheFn = orig })
	dnsCacheFn = func(_ time.Duration) ([]DNSCacheEntry, error) {
		return []DNSCacheEntry{{Name: "test", Data: "1.2.3.4", Type: "A", TTL: 30}}, nil
	}
	got := DNSCache()
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
}
