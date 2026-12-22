package vpnconfig

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

type Profile struct {
	Type       string
	Path       string
	Remotes    []Endpoint
	Routes     []string
	DNS        []string
	Domains    []string
	Hosts      []string
	FullTunnel []FullTunnelDirective
}

type Endpoint struct {
	Host string
	Port string
}

type FullTunnelDirective struct {
	Directive string
	Path      string
}

func Discover() []Profile {
	var out []Profile
	for _, dir := range candidateOpenVPNDirs() {
		out = append(out, discoverOpenVPNDir(dir)...)
	}
	for _, dir := range candidateAnyConnectDirs() {
		out = append(out, discoverAnyConnectDir(dir)...)
	}
	return out
}

func candidateOpenVPNDirs() []string {
	var dirs []string
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs,
			filepath.Join(home, "OpenVPN", "config"),
			filepath.Join(home, "OpenVPN", "config-auto"),
		)
	}
	if programFiles := os.Getenv("ProgramFiles"); programFiles != "" {
		dirs = append(dirs,
			filepath.Join(programFiles, "OpenVPN", "config"),
			filepath.Join(programFiles, "OpenVPN", "config-auto"),
			filepath.Join(programFiles, "OpenVPN Connect", "config"),
		)
	}
	if programData := os.Getenv("ProgramData"); programData != "" {
		dirs = append(dirs,
			filepath.Join(programData, "OpenVPN", "config"),
			filepath.Join(programData, "OpenVPN Connect", "config"),
		)
	}
	return uniqueStrings(dirs)
}

func candidateAnyConnectDirs() []string {
	var dirs []string
	if programData := os.Getenv("ProgramData"); programData != "" {
		dirs = append(dirs,
			filepath.Join(programData, "Cisco", "Cisco AnyConnect Secure Mobility Client", "Profile"),
			filepath.Join(programData, "Cisco", "Cisco Secure Client", "VPN", "Profile"),
		)
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		dirs = append(dirs,
			filepath.Join(appData, "Cisco", "Cisco AnyConnect Secure Mobility Client", "Profile"),
			filepath.Join(appData, "Cisco", "Cisco Secure Client", "VPN", "Profile"),
		)
	}
	return uniqueStrings(dirs)
}

// discoverOpenVPNDir walks the OpenVPN config root one level deep so it
// catches both layouts in use: profiles at the root (.ovpn directly under
// `dir`) and per-profile subdirectories (`dir/<profile>/<profile>.ovpn`,
// the GUI default). Bounded to one nested level — deeper recursion would
// drift into user-managed structure (e.g. SagerNet rule-set caches) and
// is not the OpenVPN convention. AnyConnect XML stays flat; do not mirror
// this for discoverAnyConnectDir.
func discoverOpenVPNDir(dir string) []Profile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Profile
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, openVPNDirOneLevel(filepath.Join(dir, e.Name()))...)
			continue
		}
		if !strings.EqualFold(filepath.Ext(e.Name()), ".ovpn") {
			continue
		}
		if p, err := parseOpenVPNProfile(filepath.Join(dir, e.Name())); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func openVPNDirOneLevel(dir string) []Profile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Profile
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".ovpn") {
			continue
		}
		if p, err := parseOpenVPNProfile(filepath.Join(dir, e.Name())); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func parseOpenVPNProfile(path string) (Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Profile{}, err
	}
	defer f.Close()
	p := Profile{Type: "openvpn", Path: path}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "remote":
			if len(fields) >= 2 {
				ep := Endpoint{Host: fields[1]}
				if len(fields) >= 3 {
					ep.Port = fields[2]
				}
				p.Remotes = append(p.Remotes, ep)
			}
		case "route":
			if len(fields) >= 2 {
				route := fields[1]
				if len(fields) >= 3 {
					if cidr := maskToCIDR(fields[1], fields[2]); cidr != "" {
						route = cidr
					}
				}
				p.Routes = append(p.Routes, route)
			}
		case "redirect-gateway":
			p.Routes = append(p.Routes, "0.0.0.0/0")
			p.FullTunnel = append(p.FullTunnel, FullTunnelDirective{
				Directive: redirectGatewayDirective(fields),
				Path:      path,
			})
		case "dhcp-option":
			if len(fields) >= 3 {
				switch strings.ToUpper(fields[1]) {
				case "DNS":
					p.DNS = append(p.DNS, fields[2])
				case "DOMAIN", "DOMAIN-SEARCH":
					p.Domains = append(p.Domains, fields[2:]...)
				}
			}
		}
	}
	p.Routes = uniqueStrings(p.Routes)
	p.DNS = uniqueStrings(p.DNS)
	p.Domains = uniqueStrings(cleanDomains(p.Domains))
	return p, sc.Err()
}

func redirectGatewayDirective(fields []string) string {
	for _, f := range fields[1:] {
		if strings.EqualFold(f, "def1") {
			return "redirect-gateway def1"
		}
	}
	return "redirect-gateway"
}

func discoverAnyConnectDir(dir string) []Profile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Profile
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".xml") {
			continue
		}
		if p, err := parseAnyConnectProfile(filepath.Join(dir, e.Name())); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func parseAnyConnectProfile(path string) (Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, err
	}
	p := Profile{Type: "anyconnect", Path: path}
	dec := xml.NewDecoder(strings.NewReader(string(b)))
	var current string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			current = strings.ToLower(t.Name.Local)
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if val == "" {
				continue
			}
			switch current {
			case "hostaddress":
				p.Hosts = append(p.Hosts, val)
			case "hostname":
				p.Hosts = append(p.Hosts, val)
			}
		case xml.EndElement:
			current = ""
		}
	}
	p.Hosts = uniqueStrings(p.Hosts)
	for _, h := range p.Hosts {
		if strings.Contains(h, ".") && net.ParseIP(h) == nil {
			p.Domains = append(p.Domains, h)
		}
	}
	p.Domains = uniqueStrings(cleanDomains(p.Domains))
	return p, nil
}

func maskToCIDR(network, mask string) string {
	ip := net.ParseIP(network).To4()
	m := net.ParseIP(mask).To4()
	if ip == nil || m == nil {
		return ""
	}
	ones, bits := net.IPMask(m).Size()
	if bits != 32 {
		return ""
	}
	return fmt.Sprintf("%s/%d", ip.String(), ones)
}

func cleanDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(strings.TrimPrefix(d, "*."))
		d = strings.Trim(d, ".")
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		key := strings.ToLower(s)
		if s == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}
