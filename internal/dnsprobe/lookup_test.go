package dnsprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// answerServer replies to every query with the given header flags and answer
// section (names compressed to the question).
func answerServer(t *testing.T, rcode byte, answers int, section []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := append([]byte(nil), buf[:n]...)
			reply[2], reply[3] = 0x81, 0x80|rcode
			binary.BigEndian.PutUint16(reply[6:8], uint16(answers))
			_, _ = pc.WriteTo(append(reply, section...), from)
		}
	}()
	return pc.LocalAddr().String()
}

func record(rrType uint16, data ...byte) []byte {
	rr := []byte{0xc0, 0x0c}
	rr = binary.BigEndian.AppendUint16(rr, rrType)
	rr = binary.BigEndian.AppendUint16(rr, classIN)
	rr = append(rr, 0, 0, 0, 60)
	rr = binary.BigEndian.AppendUint16(rr, uint16(len(data)))
	return append(rr, data...)
}

func TestLookupA_ReadsAddressesBehindACNAME(t *testing.T) {
	section := append(record(5, 3, 'w', 'w', 'w', 0xc0, 0x0c), record(typeA, 192, 0, 2, 15)...)
	section = append(section, record(typeA, 192, 0, 2, 16)...)
	addrs, err := LookupA(context.Background(), answerServer(t, 0, 3, section), "wiki.corp.example", time.Second)
	if err != nil || len(addrs) != 2 || addrs[0].String() != "192.0.2.15" || addrs[1].String() != "192.0.2.16" {
		t.Fatalf("addrs=%v err=%v", addrs, err)
	}
}

func TestLookupA_NegativeAnswersAreErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := LookupA(ctx, answerServer(t, 3, 0, nil), "wiki.corp.example", time.Second); err == nil || !strings.Contains(err.Error(), "NXDOMAIN") {
		t.Errorf("NXDOMAIN: err=%v", err)
	}
	if _, err := LookupA(ctx, answerServer(t, 0, 0, nil), "wiki.corp.example", time.Second); !errors.Is(err, ErrNoAddress) {
		t.Errorf("empty answer: err=%v", err)
	}
	if _, err := LookupA(ctx, answerServer(t, 0, 2, record(typeA, 192, 0, 2, 15)), "wiki.corp.example", time.Second); err == nil {
		t.Error("truncated answer accepted")
	}
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	if _, err := LookupA(ctx, silent.LocalAddr().String(), "wiki.corp.example", 100*time.Millisecond); err == nil {
		t.Error("silence accepted as an answer")
	}
}

func TestAddressQuery_RefusesBadNames(t *testing.T) {
	for _, name := range []string{"", ".", "a..b", strings.Repeat("x", 64) + ".example"} {
		if _, err := addressQuery(1, name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func FuzzParseAddresses(f *testing.F) {
	q, _ := addressQuery(1, "wiki.corp.example")
	q[7] = 1
	f.Add(append(q, record(typeA, 192, 0, 2, 15)...))
	f.Add([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0})
	f.Fuzz(func(_ *testing.T, msg []byte) { _, _ = parseAddresses(msg) })
}
