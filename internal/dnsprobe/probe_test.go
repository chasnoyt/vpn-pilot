package dnsprobe

import (
	"errors"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/psquote"
)

func TestCommandShape(t *testing.T) {
	cmd := Command("192.0.2.53", 2*time.Second)
	for _, want := range []string{
		"UdpClient",               // package consumers' stubs match on this
		"ReceiveTimeout=2000",     // timeout in ms
		"'192.0.2.53',53",         // target
		"0x12,0x34,0x01,0x00",     // RFC 1035 header start (id + RD flag)
		"$r.Length -ge 12",        // reply must include the DNS header
		"if($ok){'ok'}else{'no'}", // contract consumed by Answered
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("Command missing %q:\n%s", want, cmd)
		}
	}
	if strings.Contains(cmd, "TcpClient") {
		t.Error("Command must not use TCP (B16)")
	}
}

func TestCommandEscapesIP(t *testing.T) {
	malicious := "192.0.2.53'; Remove-Item x; '"
	cmd := Command(malicious, time.Second)
	// The payload must reach the command only in psquote-escaped form,
	// still enclosed in the Connect('...',53) single-quoted argument.
	if !strings.Contains(cmd, "$u.Connect('"+psquote.Escape(malicious)+"',53)") {
		t.Errorf("IP not psquote-escaped inside Connect: %s", cmd)
	}
}

func TestAnswered(t *testing.T) {
	cases := []struct {
		out  string
		err  error
		want bool
	}{
		{"ok", nil, true},
		{"OK\r\n", nil, true},
		{"no", nil, false},
		{"", nil, false},
		{"ok", errors.New("ps failed"), false},
	}
	for _, c := range cases {
		if got := Answered(c.out, c.err); got != c.want {
			t.Errorf("Answered(%q, %v) = %v, want %v", c.out, c.err, got, c.want)
		}
	}
}
