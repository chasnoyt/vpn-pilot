package discover

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Binary is one discovered VPN-related binary. Kind is the canonical
// identifier the wizard uses as a key; Path is absolute. Zero-value Path
// means the binary wasn't found anywhere known.
type Binary struct {
	Kind string
	Path string
}

// Well-known binary kinds used as map keys by wizard code.
const (
	BinSingBox    = "sing-box"
	BinAnyConnect = "anyconnect"
	BinOpenVPN    = "openvpn"
	BinKaring     = "karing"
	BinHiddify    = "hiddify"
	BinThrone     = "throne"
	BinHapp       = "happ"
	BinAmneziaWG  = "amneziawg"
	BinV2rayN     = "v2rayn"
)

type envCandidate struct {
	Env   string
	Parts []string
}

type binaryHint struct {
	Kind          string
	ExeNames      []string
	RegistryNames []string
	EnvPaths      []envCandidate
}

var binaryKinds = []string{
	BinSingBox,
	BinAnyConnect,
	BinOpenVPN,
	BinKaring,
	BinHiddify,
	BinThrone,
	BinHapp,
	BinAmneziaWG,
	BinV2rayN,
}

// binaryHints are discovery hints, not runtime configuration. They feed the
// wizard and diagnostics only; configured client paths in config.yaml remain
// the authoritative paths used to launch processes.
var binaryHints = map[string]binaryHint{
	BinSingBox: {
		Kind:          BinSingBox,
		ExeNames:      []string{"sing-box.exe"},
		RegistryNames: []string{"sing-box"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "sing-box", "sing-box.exe"),
			envPath("ProgramFiles(x86)", "sing-box", "sing-box.exe"),
			envPath("LOCALAPPDATA", "Programs", "sing-box", "sing-box.exe"),
			envPath("SystemDrive", "singbox", "sing-box.exe"),
			envPath("SystemDrive", "sing-box", "sing-box.exe"),
		},
	},
	BinAnyConnect: {
		Kind:          BinAnyConnect,
		ExeNames:      []string{"vpncli.exe"},
		RegistryNames: []string{"Cisco AnyConnect", "Cisco Secure Client", "AnyConnect Secure Mobility"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "Cisco", "Cisco AnyConnect Secure Mobility Client", "vpncli.exe"),
			envPath("ProgramFiles(x86)", "Cisco", "Cisco AnyConnect Secure Mobility Client", "vpncli.exe"),
			envPath("ProgramFiles", "Cisco", "Cisco Secure Client", "vpncli.exe"),
			envPath("ProgramFiles(x86)", "Cisco", "Cisco Secure Client", "vpncli.exe"),
		},
	},
	BinOpenVPN: {
		Kind:          BinOpenVPN,
		ExeNames:      []string{"openvpn.exe", "OpenVPNConnect.exe"},
		RegistryNames: []string{"OpenVPN"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "OpenVPN", "bin", "openvpn.exe"),
			envPath("ProgramFiles(x86)", "OpenVPN", "bin", "openvpn.exe"),
			envPath("ProgramFiles", "OpenVPN Connect", "OpenVPNConnect.exe"),
			envPath("ProgramFiles(x86)", "OpenVPN Connect", "OpenVPNConnect.exe"),
			envPath("LOCALAPPDATA", "Programs", "OpenVPN Connect", "OpenVPNConnect.exe"),
		},
	},
	BinKaring: {
		Kind:          BinKaring,
		ExeNames:      []string{"karing.exe"},
		RegistryNames: []string{"Karing"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "Karing", "karing.exe"),
			envPath("ProgramFiles(x86)", "Karing", "karing.exe"),
			envPath("LOCALAPPDATA", "Programs", "Karing", "karing.exe"),
			envPath("LOCALAPPDATA", "Karing", "karing.exe"),
			envPath("SystemDrive", "karing", "karing.exe"),
		},
	},
	BinHiddify: {
		Kind:          BinHiddify,
		ExeNames:      []string{"Hiddify.exe", "hiddify.exe"},
		RegistryNames: []string{"Hiddify", "Hiddify App"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "Hiddify", "Hiddify.exe"),
			envPath("ProgramFiles(x86)", "Hiddify", "Hiddify.exe"),
			envPath("LOCALAPPDATA", "Programs", "Hiddify", "Hiddify.exe"),
			envPath("LOCALAPPDATA", "Hiddify", "Hiddify.exe"),
			envPath("SystemDrive", "Hiddify", "Hiddify.exe"),
		},
	},
	BinThrone: {
		Kind:          BinThrone,
		ExeNames:      []string{"Throne.exe", "throne.exe", "nekoray.exe", "Nekoray.exe"},
		RegistryNames: []string{"Throne", "Nekoray", "NekoRay"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "Throne", "Throne.exe"),
			envPath("ProgramFiles(x86)", "Throne", "Throne.exe"),
			envPath("LOCALAPPDATA", "Programs", "Throne", "Throne.exe"),
			envPath("LOCALAPPDATA", "Throne", "Throne.exe"),
			envPath("SystemDrive", "Throne", "Throne.exe"),
		},
	},
	BinHapp: {
		Kind:     BinHapp,
		ExeNames: []string{"Happ.exe", "happ.exe"},
		// Uninstall DisplayName is "Happ - Proxy Utility <version>". Match the
		// full phrase, not a bare "Happ" — a Contains("happ") needle would also
		// hit unrelated entries like "Happy …" and surface a bogus binary path.
		RegistryNames: []string{"Happ - Proxy Utility"},
		EnvPaths: []envCandidate{
			// Inno Setup machine scope (winget Happ.Happ InstallLocation).
			envPath("ProgramFiles", "FlyFrogLLC", "Happ", "Happ.exe"),
			envPath("ProgramFiles(x86)", "FlyFrogLLC", "Happ", "Happ.exe"),
			envPath("ProgramFiles", "Happ", "Happ.exe"),
			envPath("ProgramFiles(x86)", "Happ", "Happ.exe"),
			envPath("LOCALAPPDATA", "Programs", "Happ", "Happ.exe"),
			envPath("LOCALAPPDATA", "Happ", "Happ.exe"),
			envPath("SystemDrive", "Happ", "Happ.exe"),
		},
	},
	BinAmneziaWG: {
		Kind:          BinAmneziaWG,
		ExeNames:      []string{"amneziawg.exe", "AmneziaWG.exe", "AmneziaVPN.exe"},
		RegistryNames: []string{"AmneziaWG", "AmneziaVPN"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "AmneziaVPN", "amneziawg.exe"),
			envPath("ProgramFiles(x86)", "AmneziaVPN", "amneziawg.exe"),
			envPath("ProgramFiles", "AmneziaVPN", "AmneziaVPN.exe"),
			envPath("ProgramFiles(x86)", "AmneziaVPN", "AmneziaVPN.exe"),
			envPath("ProgramFiles", "AmneziaWG", "amneziawg.exe"),
			envPath("ProgramFiles(x86)", "AmneziaWG", "amneziawg.exe"),
			envPath("LOCALAPPDATA", "Programs", "AmneziaWG", "amneziawg.exe"),
		},
	},
	BinV2rayN: {
		Kind:          BinV2rayN,
		ExeNames:      []string{"v2rayN.exe", "v2rayn.exe"},
		RegistryNames: []string{"v2rayN"},
		EnvPaths: []envCandidate{
			envPath("ProgramFiles", "v2rayN", "v2rayN.exe"),
			envPath("ProgramFiles(x86)", "v2rayN", "v2rayN.exe"),
			envPath("LOCALAPPDATA", "Programs", "v2rayN", "v2rayN.exe"),
			envPath("LOCALAPPDATA", "v2rayN", "v2rayN.exe"),
			envPath("SystemDrive", "v2rayN", "v2rayN.exe"),
		},
	},
}

// pathLookupFn is the exec.LookPath seam for tests.
var pathLookupFn = exec.LookPath

var envLookupFn = os.Getenv
var registryBinaryPathsFn = registryBinaryPaths

const registryBinaryCacheTTL = time.Minute

var registryBinaryCache struct {
	sync.Mutex
	at    time.Time
	paths map[string][]string
}

// binaryCatalog keeps installation discovery fixed for one Pilot process.
// Live adapter and port discovery remains independent of this snapshot.
type binaryCatalog struct {
	once sync.Once
	scan func() map[string]Binary
	bins map[string]Binary
}

func (c *binaryCatalog) snapshot() map[string]Binary {
	c.once.Do(func() { c.bins = c.scan() })
	out := make(map[string]Binary, len(c.bins))
	for kind, bin := range c.bins {
		out[kind] = bin
	}
	return out
}

var startupBinaryCatalog = binaryCatalog{scan: FindBinaries}

// StartupBinaries scans installed programs once per Pilot process, on the
// first startup discovery. A restart is required to detect a new install.
// Return a copy so wizard/UI consumers cannot change the shared catalog.
func StartupBinaries() map[string]Binary {
	return startupBinaryCatalog.snapshot()
}

// FindBinaries scans PATH, Windows registry install hints, and environment
// rooted fallback locations for the well-known VPN binaries. Missing entries
// return zero-value Path. Callers that want "only the found ones" should
// filter on Path != "".
func FindBinaries() map[string]Binary {
	out := make(map[string]Binary, len(binaryKinds))
	var unresolved []string
	for _, kind := range binaryKinds {
		hint, ok := binaryHints[kind]
		if !ok {
			out[kind] = Binary{Kind: kind}
			continue
		}
		bin := Binary{Kind: kind, Path: findBinary(hint)}
		if bin.Path == "" {
			unresolved = append(unresolved, kind)
		}
		out[kind] = bin
	}
	if len(unresolved) == 0 || registryBinaryPathsFn == nil {
		return out
	}
	registryPaths := registryBinaryPathsFn(binaryHints)
	for _, kind := range unresolved {
		if p := findExistingPath(registryPaths[kind]); p != "" {
			out[kind] = Binary{Kind: kind, Path: p}
		}
	}
	return out
}

// FindBinary is FindBinaries for one kind. Returns zero-value Binary when
// the kind is unknown.
func FindBinary(kind string) Binary {
	if _, ok := binaryHints[kind]; !ok {
		return Binary{Kind: kind}
	}
	return FindBinaries()[kind]
}

func findBinary(hint binaryHint) string {
	for _, exe := range hint.ExeNames {
		if p, err := pathLookupFn(exe); err == nil && p != "" {
			return p
		}
	}
	return findExistingPath(envPaths(hint.EnvPaths))
}

func findExistingPath(paths []string) string {
	for _, p := range compactPaths(paths) {
		if fileExists(p) {
			return p
		}
	}
	return ""
}

func envPath(env string, parts ...string) envCandidate {
	return envCandidate{Env: env, Parts: parts}
}

func envPaths(candidates []envCandidate) []string {
	paths := make([]string, 0, len(candidates))
	for _, c := range candidates {
		root := strings.TrimSpace(envLookupFn(c.Env))
		if root == "" {
			continue
		}
		paths = append(paths, filepath.Join(append([]string{root}, c.Parts...)...))
	}
	return paths
}

func compactPaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		p = strings.Trim(strings.TrimSpace(p), `"`)
		if p == "" {
			continue
		}
		key := strings.ToLower(filepath.Clean(p))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

type registryBinaryRow struct {
	Source          string `json:"Source"`
	Exe             string `json:"Exe"`
	Path            string `json:"Path"`
	DisplayName     string `json:"DisplayName"`
	DisplayIcon     string `json:"DisplayIcon"`
	InstallLocation string `json:"InstallLocation"`
}

func registryBinaryPaths(hints map[string]binaryHint) map[string][]string {
	registryBinaryCache.Lock()
	if registryBinaryCache.paths != nil && time.Since(registryBinaryCache.at) < registryBinaryCacheTTL {
		paths := cloneRegistryPaths(registryBinaryCache.paths)
		registryBinaryCache.Unlock()
		return paths
	}
	registryBinaryCache.Unlock()

	rows, err := queryRegistryBinaryRows(hints, 3*time.Second)
	if err != nil {
		return nil
	}
	paths := registryRowsToPaths(rows, hints)

	registryBinaryCache.Lock()
	registryBinaryCache.at = time.Now()
	registryBinaryCache.paths = cloneRegistryPaths(paths)
	registryBinaryCache.Unlock()

	return paths
}

func cloneRegistryPaths(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for kind, paths := range in {
		out[kind] = append([]string(nil), paths...)
	}
	return out
}

func queryRegistryBinaryRows(hints map[string]binaryHint, timeout time.Duration) ([]registryBinaryRow, error) {
	exes := allExeNames(hints)
	if len(exes) == 0 {
		return nil, nil
	}
	_ = timeout // kept for callers; native path is registry-bounded.
	return enumerateRegistryBinaries(exes)
}

func allExeNames(hints map[string]binaryHint) []string {
	seen := map[string]bool{}
	var out []string
	for _, hint := range hints {
		for _, exe := range hint.ExeNames {
			key := strings.ToLower(exe)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, exe)
		}
	}
	sort.Strings(out)
	return out
}

func registryRowsToPaths(rows []registryBinaryRow, hints map[string]binaryHint) map[string][]string {
	out := make(map[string][]string)
	for _, row := range rows {
		if kind := kindForRegistryExe(row.Exe, hints); kind != "" {
			out[kind] = append(out[kind], row.Path)
			continue
		}
		kind := kindForRegistryDisplay(row.DisplayName, hints)
		if kind == "" {
			continue
		}
		if p := executableFromDisplayIcon(row.DisplayIcon); p != "" && !isInstallerArtifact(p) {
			out[kind] = append(out[kind], p)
		}
		if row.InstallLocation != "" {
			for _, exe := range hints[kind].ExeNames {
				out[kind] = append(out[kind], filepath.Join(row.InstallLocation, exe))
			}
		}
	}
	for kind, paths := range out {
		out[kind] = compactPaths(paths)
	}
	return out
}

func kindForRegistryExe(exe string, hints map[string]binaryHint) string {
	exe = strings.ToLower(strings.TrimSpace(exe))
	if exe == "" {
		return ""
	}
	for kind, hint := range hints {
		for _, candidate := range hint.ExeNames {
			if strings.EqualFold(exe, candidate) {
				return kind
			}
		}
	}
	return ""
}

func kindForRegistryDisplay(display string, hints map[string]binaryHint) string {
	display = strings.ToLower(display)
	if display == "" {
		return ""
	}
	for kind, hint := range hints {
		for _, needle := range hint.RegistryNames {
			if needle != "" && strings.Contains(display, strings.ToLower(needle)) {
				return kind
			}
		}
	}
	return ""
}

// installerArtifactRe matches installer-framework maintenance/uninstaller
// executables that uninstall-registry entries routinely put into DisplayIcon:
// Qt Installer Framework's maintenancetool.exe, Inno Setup's unins000.exe,
// NSIS uninstall.exe/uninst.exe. They prove an install ENTRY exists, not that
// the client binary does, and must never be reported as the client binary
// (live case: an AmneziaVPN leftover surfaced "binary maintenancetool.exe"
// while the actual GUI exe had been deleted).
var installerArtifactRe = regexp.MustCompile(`^(maintenancetool|unins\d*|uninstall(er)?|uninst)\.exe$`)

func isInstallerArtifact(path string) bool {
	return installerArtifactRe.MatchString(strings.ToLower(filepath.Base(path)))
}

func executableFromDisplayIcon(icon string) string {
	icon = strings.TrimSpace(icon)
	if icon == "" {
		return ""
	}
	if strings.HasPrefix(icon, `"`) {
		rest := strings.TrimPrefix(icon, `"`)
		if end := strings.Index(rest, `"`); end >= 0 {
			return rest[:end]
		}
	}
	lower := strings.ToLower(icon)
	if idx := strings.Index(lower, ".exe"); idx >= 0 {
		return icon[:idx+len(".exe")]
	}
	if idx := strings.Index(icon, ","); idx >= 0 {
		return strings.TrimSpace(icon[:idx])
	}
	return icon
}
