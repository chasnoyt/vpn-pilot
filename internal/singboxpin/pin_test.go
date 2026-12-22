package singboxpin

import (
	"strings"
	"testing"
)

func TestEmbeddedPinIsValidAndCoversWindowsAMD64(t *testing.T) {
	p := Current()
	if p.Version != "1.11.15" {
		// AGENTS.md: sing-box is pinned to 1.11.15; moving it needs B8
		// (sbgen emits 1.11-only DNS/outbound shapes). Change both together.
		t.Fatalf("pinned version = %q, want 1.11.15 until B8 lands", p.Version)
	}
	a, ok := p.For("windows", "amd64")
	if !ok {
		t.Fatal("no pin for windows-amd64, the only shipped platform")
	}
	if got, want := p.URL(a), "https://github.com/SagerNet/sing-box/releases/download/v1.11.15/sing-box-1.11.15-windows-amd64.zip"; got != want {
		t.Fatalf("URL = %q, want %q", got, want)
	}
}

func TestParseRejectsWeakPins(t *testing.T) {
	good := `{"version":"1.2.3","release_base":"https://example.test/dl","assets":{"windows-amd64":{"archive":"x-1.2.3.zip","archive_sha256":"` +
		strings.Repeat("A", 64) + `","archive_size":10,"exe_sha256":"` + strings.Repeat("B", 64) + `","license_sha256":"` + strings.Repeat("C", 64) + `"}}}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatalf("good pin rejected: %v", err)
	}
	cases := map[string]string{
		"v-prefixed version":         strings.Replace(good, `"version":"1.2.3"`, `"version":"v1.2.3"`, 1),
		"plain http base":            strings.Replace(good, "https://", "http://", 1),
		"lower-case hash":            strings.Replace(good, strings.Repeat("A", 64), strings.Repeat("a", 64), 1),
		"short hash":                 strings.Replace(good, strings.Repeat("B", 64), strings.Repeat("B", 63), 1),
		"archive of another version": strings.Replace(good, "x-1.2.3.zip", "x-9.9.9.zip", 1),
		"no size":                    strings.Replace(good, `"archive_size":10`, `"archive_size":0`, 1),
		"no assets":                  `{"version":"1.2.3","release_base":"https://example.test/dl","assets":{}}`,
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted, want an error", name)
		}
	}
	if _, ok := Current().For("windows", "mips"); ok {
		t.Fatal("an unpinned platform must report ok=false")
	}
}
