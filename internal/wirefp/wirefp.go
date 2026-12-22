// Package wirefp identifies a network protocol from the leading bytes of a
// payload ("wire fingerprint"). It exists to make "a listener got bytes it
// could not parse" logs readable: instead of an opaque escaped dump like
// \x05\x01\x00..., it answers "what protocol is this actually?" so a
// protocol-mismatch (e.g. a SOCKS client hitting an HTTP inbound) is obvious.
//
// It is deliberately signature-only (no full parsing): it reads at most a
// handful of leading bytes and never trusts attacker-controlled length fields,
// so it is safe to run on arbitrary/hostile input. Unknown input returns a hex
// preview rather than guessing.
package wirefp

import (
	"fmt"
	"strconv"
	"strings"
)

// Describe classifies a short prefix of raw bytes by its on-the-wire signature
// and returns a human label. Recognized: SOCKS5/SOCKS4, TLS (ClientHello /
// record), HTTP, SSH, plain ASCII; everything else returns a hex preview.
func Describe(b []byte) string {
	if len(b) == 0 {
		return "empty payload"
	}
	switch {
	case b[0] == 0x05:
		return socks5Label(b)
	case b[0] == 0x04 && len(b) >= 2 && (b[1] == 0x01 || b[1] == 0x02):
		return "SOCKS4/4a request"
	case b[0] == 0x16 && len(b) >= 2 && b[1] == 0x03:
		return "TLS ClientHello (TLS/SSL handshake)"
	case (b[0] == 0x14 || b[0] == 0x15 || b[0] == 0x17) && len(b) >= 2 && b[1] == 0x03:
		return "TLS record (non-handshake)"
	case httpMethodPrefix(b):
		return "HTTP request"
	case hasASCIIPrefix(b, "SSH-"):
		return "SSH client banner"
	case printableASCII(b):
		return "ASCII text " + asciiPreview(b, 32)
	default:
		return "unrecognized binary (first bytes: " + hexPreview(b, 8) + ")"
	}
}

// socks5Label distinguishes the SOCKS5 client greeting (05 NMETHODS m...) from
// a request (05 CMD 00 ATYP ...). The two share the 05 prefix; b[2]==0x00 plus
// a valid command byte and length>=4 marks a request. Best-effort: the byte
// streams overlap, so greeting-vs-request is a hint, the "SOCKS5" identity is
// the load-bearing part.
func socks5Label(b []byte) string {
	// Request: 05 CMD 00 ATYP ... -- require a valid CMD (1-3) AND a valid ATYP
	// (1=IPv4, 3=domain, 4=IPv6). The ATYP check disambiguates a request from a
	// multi-method greeting like 05 02 00 02 (which has b[3]=0x02, not an ATYP).
	if len(b) >= 4 && b[2] == 0x00 && b[1] >= 0x01 && b[1] <= 0x03 &&
		(b[3] == 0x01 || b[3] == 0x03 || b[3] == 0x04) {
		return "SOCKS5 request (" + socks5Cmd(b[1]) + ")"
	}
	if len(b) >= 2 && b[1] >= 1 && b[1] <= 16 {
		return "SOCKS5 client greeting (auth: " + socks5Methods(b) + ")"
	}
	return "SOCKS5 handshake"
}

func socks5Cmd(c byte) string {
	switch c {
	case 0x01:
		return "CONNECT"
	case 0x02:
		return "BIND"
	case 0x03:
		return "UDP ASSOCIATE"
	default:
		return fmt.Sprintf("cmd 0x%02x", c)
	}
}

func socks5Methods(b []byte) string {
	n := int(b[1])
	end := 2 + n
	if end > len(b) {
		end = len(b)
	}
	if 2 >= end {
		return "?"
	}
	names := make([]string, 0, end-2)
	for _, m := range b[2:end] {
		switch m {
		case 0x00:
			names = append(names, "no-auth")
		case 0x01:
			names = append(names, "gssapi")
		case 0x02:
			names = append(names, "user/pass")
		case 0xff:
			names = append(names, "no-acceptable")
		default:
			names = append(names, fmt.Sprintf("0x%02x", m))
		}
	}
	return strings.Join(names, ",")
}

func httpMethodPrefix(b []byte) bool {
	for _, p := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ", "HTTP/"} {
		if hasASCIIPrefix(b, p) {
			return true
		}
	}
	return false
}

func hasASCIIPrefix(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	return string(b[:len(prefix)]) == prefix
}

func printableASCII(b []byte) bool {
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func asciiPreview(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		return strconv.Quote(s[:n]) + "..."
	}
	return strconv.Quote(s)
}

func hexPreview(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return strings.Join(parts, " ")
}
