package discover

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// HostsEntry is one non-comment line from the Windows hosts file. A line like
// `192.168.1.10  printer.lan home-printer  # local LAN`
// becomes {IP: "192.168.1.10", Hostnames: ["printer.lan", "home-printer"],
// Comment: "local LAN"}. Localhost-only entries are filtered out by the
// public Hosts() function so the UI panel doesn't drown in the Windows
// default 127.0.0.1/::1 mappings.
type HostsEntry struct {
	IP        string
	Hostnames []string
	Comment   string
}

// hostsPathFn is the test seam — production reads
// %SystemRoot%\System32\drivers\etc\hosts (Windows). On non-Windows the env
// var is empty and the function returns "" so Hosts() returns nil.
var hostsPathFn = defaultHostsPath

func defaultHostsPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return ""
	}
	return filepath.Join(root, "System32", "drivers", "etc", "hosts")
}

// Hosts reads the Windows hosts file and returns the meaningful (non-comment,
// non-localhost) entries. Best-effort — a missing file or read error returns
// nil with no error so callers can treat empty as "we don't know".
func Hosts() []HostsEntry {
	path := hostsPathFn()
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseHosts(bufio.NewScanner(f))
}

func parseHosts(s *bufio.Scanner) []HostsEntry {
	var out []HostsEntry
	for s.Scan() {
		line := s.Text()
		entry, ok := parseHostsLine(line)
		if !ok {
			continue
		}
		if isLocalhostEntry(entry) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// parseHostsLine returns the parsed entry and true when the line carries a
// resolvable mapping. Comment-only lines, blank lines, and malformed lines
// (no IP, no hostname) yield ok=false.
func parseHostsLine(line string) (HostsEntry, bool) {
	commentIdx := strings.IndexByte(line, '#')
	var comment string
	if commentIdx >= 0 {
		comment = strings.TrimSpace(line[commentIdx+1:])
		line = line[:commentIdx]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return HostsEntry{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return HostsEntry{}, false
	}
	ip := fields[0]
	if net.ParseIP(ip) == nil {
		return HostsEntry{}, false
	}
	return HostsEntry{
		IP:        ip,
		Hostnames: fields[1:],
		Comment:   comment,
	}, true
}

// isLocalhostEntry reports whether the entry is one of the default Windows
// hosts-file mappings: 127.0.0.1/::1 → localhost (and trivial variations).
// Filtered out in Hosts() because they are noise and never represent user
// override intent.
func isLocalhostEntry(e HostsEntry) bool {
	switch strings.ToLower(strings.TrimSpace(e.IP)) {
	case "127.0.0.1", "::1":
		// Suppress only when every hostname is a localhost variant; users
		// occasionally map app aliases on top of 127.0.0.1 deliberately.
		for _, h := range e.Hostnames {
			if !isLocalhostName(h) {
				return false
			}
		}
		return true
	}
	return false
}

func isLocalhostName(h string) bool {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "localhost", "ip6-localhost", "ip6-loopback", "broadcasthost", "":
		return true
	}
	return false
}
