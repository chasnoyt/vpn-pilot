package wirefp

import (
	"strconv"
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string // substring that must appear
	}{
		{"empty", nil, "empty"},
		{"socks5 greeting (RustDesk)", []byte{0x05, 0x01, 0x00}, "SOCKS5 client greeting"},
		{"socks5 greeting methods", []byte{0x05, 0x02, 0x00, 0x02}, "no-auth,user/pass"},
		{"socks5 connect request", []byte{0x05, 0x01, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x50}, "SOCKS5 request (CONNECT)"},
		{"socks4", []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4}, "SOCKS4"},
		{"tls clienthello", []byte{0x16, 0x03, 0x01, 0x00, 0x2a}, "TLS ClientHello"},
		{"tls appdata", []byte{0x17, 0x03, 0x03, 0x00, 0x10}, "TLS record (non-handshake)"},
		{"http get", []byte("GET / HTTP/1.1\r\n"), "HTTP request"},
		{"http connect", []byte("CONNECT example.com:443 HTTP/1.1\r\n"), "HTTP request"},
		{"ssh", []byte("SSH-2.0-OpenSSH_9.6\r\n"), "SSH client banner"},
		{"ascii junk", []byte("hello there"), "ASCII text"},
		{"binary", []byte{0xde, 0xad, 0xbe, 0xef}, "unrecognized binary"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Describe(tc.in)
			if !strings.Contains(got, tc.want) {
				t.Errorf("Describe(% x) = %q; want substring %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestDescribe_DecodesGoQuotedLog mirrors the real flow: a sing-box log carries
// the bytes as a Go-quoted string ("\x05\x01\x00..."); unquoting then Describe
// must yield the SOCKS5 label. This is the exact RustDesk-on-:18080 case.
func TestDescribe_DecodesGoQuotedLog(t *testing.T) {
	quoted := `"\x05\x01\x00\x01\x7f\x00\x00\x01\x00P"`
	unq, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatalf("unquote failed: %v", err)
	}
	got := Describe([]byte(unq))
	if !strings.Contains(got, "SOCKS5") {
		t.Errorf("got %q; want a SOCKS5 label", got)
	}
}
