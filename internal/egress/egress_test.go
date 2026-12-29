package egress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseIPInfoJSON_full(t *testing.T) {
	body := []byte(`{"ip":"203.0.113.45","hostname":"static.example.com","city":"Frankfurt","region":"Hesse","country":"de","org":"AS24940 Hetzner Online GmbH"}`)
	info, err := parseIPInfoJSON(body)
	if err != nil {
		t.Fatalf("parseIPInfoJSON: %v", err)
	}
	if info.IP != "203.0.113.45" {
		t.Errorf("IP = %q, want 203.0.113.45", info.IP)
	}
	if info.CountryCode != "DE" {
		t.Errorf("CountryCode = %q, want DE", info.CountryCode)
	}
	if info.ASN != "AS24940" {
		t.Errorf("ASN = %q, want AS24940", info.ASN)
	}
	if info.Org != "Hetzner Online GmbH" {
		t.Errorf("Org = %q, want Hetzner Online GmbH", info.Org)
	}
	if info.City != "Frankfurt" {
		t.Errorf("City = %q", info.City)
	}
}

func TestParseIPInfoJSON_orgWithoutASN(t *testing.T) {
	body := []byte(`{"ip":"203.0.113.45","country":"US","org":"Generic ISP"}`)
	info, err := parseIPInfoJSON(body)
	if err != nil {
		t.Fatalf("parseIPInfoJSON: %v", err)
	}
	if info.ASN != "" {
		t.Errorf("ASN = %q, want empty", info.ASN)
	}
	if info.Org != "Generic ISP" {
		t.Errorf("Org = %q, want Generic ISP", info.Org)
	}
}

func TestParseIPInfoJSON_missingIP(t *testing.T) {
	body := []byte(`{"country":"US"}`)
	_, err := parseIPInfoJSON(body)
	if err == nil {
		t.Fatalf("expected error on empty IP")
	}
}

func TestSummary(t *testing.T) {
	cases := []struct {
		name string
		info Info
		want string
	}{
		{"full", Info{IP: "203.0.113.45", Org: "Hetzner Online GmbH", CountryCode: "DE"}, "203.0.113.45 - Hetzner Online GmbH - DE"},
		{"only ip", Info{IP: "203.0.113.45"}, "203.0.113.45"},
		{"err only", Info{Err: "timeout"}, "lookup error: timeout"},
		{"empty", Info{}, "(no egress data yet)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.info.Summary()
			if got != tc.want {
				t.Errorf("Summary() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLookup_endToEnd(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.45","country":"DE","org":"AS24940 Hetzner Online GmbH","city":"Frankfurt","region":"Hesse"}`))
	}))
	defer primary.Close()
	v6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8::1\n"))
	}))
	defer v6.Close()

	l := NewLookuper(2 * time.Second)
	l.PrimaryURL = primary.URL
	l.V6URL = v6.URL
	l.V6Client = l.HTTPClient // httptest listens on 127.0.0.1

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	info := l.Lookup(ctx)
	if info.IP != "203.0.113.45" {
		t.Errorf("IP = %q", info.IP)
	}
	if info.IP6 != "2001:db8::1" {
		t.Errorf("IP6 = %q, want 2001:db8::1", info.IP6)
	}
	if info.Err != "" {
		t.Errorf("Err = %q, want empty", info.Err)
	}
	if info.At.IsZero() {
		t.Errorf("At was zero")
	}
}

func TestLookup_primaryFailV6OK(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer primary.Close()
	v6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8::1"))
	}))
	defer v6.Close()

	l := NewLookuper(2 * time.Second)
	l.PrimaryURL = primary.URL
	l.V6URL = v6.URL
	l.V6Client = l.HTTPClient // httptest listens on 127.0.0.1

	info := l.Lookup(context.Background())
	if info.IP != "" {
		t.Errorf("IP should be empty on primary failure, got %q", info.IP)
	}
	if !strings.Contains(info.Err, "502") {
		t.Errorf("Err = %q, expected to mention 502", info.Err)
	}
	if info.IP6 != "2001:db8::1" {
		t.Errorf("IP6 should still be set on v6-only success, got %q", info.IP6)
	}
}

func TestLookup_primaryOKV6Fail(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.45","country":"DE"}`))
	}))
	defer primary.Close()
	v6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer v6.Close()

	l := NewLookuper(2 * time.Second)
	l.PrimaryURL = primary.URL
	l.V6URL = v6.URL
	l.V6Client = l.HTTPClient // httptest listens on 127.0.0.1

	info := l.Lookup(context.Background())
	if info.IP != "203.0.113.45" {
		t.Errorf("IP = %q", info.IP)
	}
	if info.IP6 != "" {
		t.Errorf("IP6 should be empty on v6 fail, got %q", info.IP6)
	}
	if info.Err != "" {
		t.Errorf("Err should stay empty when primary succeeded; got %q", info.Err)
	}
}

func TestToEventFromEvent_roundtrip(t *testing.T) {
	src := Info{
		IP: "203.0.113.45", IP6: "2001:db8::1",
		CountryCode: "DE", Region: "Hesse", City: "Frankfurt",
		Org: "Hetzner", ASN: "AS24940", Hostname: "static.example.com",
		At: time.Date(2026, 5, 3, 12, 0, 0, 0, time.UTC), Err: "",
	}
	got := FromEvent(src.ToEvent())
	if got != src {
		t.Errorf("roundtrip mismatch:\n got  %+v\n want %+v", got, src)
	}
}
