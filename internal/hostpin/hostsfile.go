package hostpin

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"sort"
	"strings"
)

const (
	blockBegin = "# >>> VPN Pilot host fallback: last known addresses while DNS does not answer (managed, do not edit)"
	blockEnd   = "# <<< VPN Pilot host fallback"
)

var errBrokenBlock = errors.New("the VPN Pilot block in the hosts file has no end line; remove it by hand")

// splitHosts separates our block from the rest of the hosts file. The rest is
// returned byte for byte, whatever its encoding and line endings.
func splitHosts(body []byte) (rest []byte, block map[string]netip.Addr, err error) {
	block = map[string]netip.Addr{}
	start := lineStart(body, blockBegin)
	if start < 0 {
		return body, block, nil
	}
	size := lineStart(body[start:], blockEnd)
	if size < 0 {
		return body, block, errBrokenBlock
	}
	end := start + size
	for _, line := range strings.Split(string(body[start:end]), "\n") {
		addr, names := parseLine(line)
		if !addr.IsValid() {
			continue
		}
		for _, n := range names {
			block[n] = addr
		}
	}
	if nl := bytes.IndexByte(body[end:], '\n'); nl >= 0 {
		end += nl + 1
	} else {
		end = len(body)
	}
	rest = append(append([]byte(nil), body[:start]...), body[end:]...)
	return rest, block, nil
}

// lineStart finds the offset of the line that begins with marker, or -1.
func lineStart(body []byte, marker string) int {
	from := 0
	for {
		i := bytes.Index(body[from:], []byte(marker))
		if i < 0 {
			return -1
		}
		i += from
		if i == 0 || body[i-1] == '\n' {
			return i
		}
		from = i + len(marker)
	}
}

// joinHosts appends the block for pins to rest; no pins = rest unchanged.
func joinHosts(rest []byte, pins map[string]netip.Addr) []byte {
	if len(pins) == 0 {
		return rest
	}
	eol := "\r\n"
	if bytes.IndexByte(rest, '\n') >= 0 && !bytes.Contains(rest, []byte("\r\n")) {
		eol = "\n"
	}
	names := make([]string, 0, len(pins))
	for n := range pins {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	b.Write(rest)
	if len(rest) > 0 && rest[len(rest)-1] != '\n' {
		b.WriteString(eol)
	}
	b.WriteString(blockBegin + eol)
	for _, n := range names {
		b.WriteString(pins[n].String() + "\t" + n + eol)
	}
	b.WriteString(blockEnd + eol)
	return b.Bytes()
}

// hostNames lists every name mapped in a hosts file body.
func hostNames(body []byte) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(strings.TrimPrefix(string(body), "\ufeff"), "\n") {
		addr, names := parseLine(line)
		if !addr.IsValid() {
			continue
		}
		for _, n := range names {
			out[n] = true
		}
	}
	return out
}

func parseLine(line string) (netip.Addr, []string) {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return netip.Addr{}, nil
	}
	addr, err := netip.ParseAddr(fields[0])
	if err != nil {
		return netip.Addr{}, nil
	}
	names := make([]string, 0, len(fields)-1)
	for _, f := range fields[1:] {
		names = append(names, normalizeName(f))
	}
	return addr, names
}

// overwrite replaces the file's content in place: the file keeps its owner and
// ACL, and it is never empty on disk — the common prefix (the user's own
// lines) is rewritten with identical bytes and only the tail changes.
func overwrite(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(body, 0); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Truncate(int64(len(body))); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
