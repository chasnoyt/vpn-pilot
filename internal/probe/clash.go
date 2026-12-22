package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/sbgen"
)

// ClashSnapshot is one read-only sample of sing-box's clash_api state. All
// fields are best-effort; on failure Err carries a short cause and the rest
// stays zero. UI consumers must treat empty snapshots as "pending" rather
// than "no traffic".
type ClashSnapshot struct {
	Version       string
	Connections   []ClashConn
	UploadTotal   uint64
	DownloadTotal uint64
	At            time.Time
	Err           string
}

// ClashConn is one active connection observed by sing-box's router. Chains[0]
// is the outermost outbound (the watchdog client name in the auto-mode
// generator). Rule names the sing-box rule that matched, RulePayload its
// argument (e.g. "domain_suffix" / ".cloudflare.com").
type ClashConn struct {
	ID          string
	Process     string
	Host        string
	SrcIP       string
	SrcPort     string
	DstIP       string
	DstPort     string
	Network     string
	Upload      uint64
	Download    uint64
	Start       time.Time
	Chains      []string
	Rule        string
	RulePayload string
}

// Outbound returns the routing chain's outermost step (== sing-box outbound
// tag == watchdog client name), or "" when the chain is empty.
//
// Supervisor-owned selectors (`pilot-egress`, `pilot-via-<client>`) are
// wrappers, not underlays: a connection through one still exits via the
// client the selector points at, and attributing bytes to the wrapper would
// hide every client from the per-client panels. So the first non-selector
// step wins, whichever end of the chain sing-box put it at; a chain made of
// nothing but selectors (traffic parked on `block`) falls back to Chains[0].
func (c ClashConn) Outbound() string {
	if len(c.Chains) == 0 {
		return ""
	}
	for _, step := range c.Chains {
		if step != "" && !sbgen.IsPilotSelectorTag(step) {
			return step
		}
	}
	return c.Chains[0]
}

// ClashClient is a minimal HTTP client for sing-box's experimental clash_api.
// It consumes the read-only endpoints the transparency UI needs, plus exactly
// one narrowly-scoped mutation: the pilot-egress selector flip that powers
// hot profile switching (SelectorNow / SwitchSelector). No /providers,
// /rules, /configs mutations.
type ClashClient struct {
	BaseURL string
	Secret  string
	HTTP    *http.Client
}

// NewClashClient builds a client from cfg. Returns nil when clash_api is
// disabled or has no URL — callers should treat that as "snapshot pending".
func NewClashClient(cfg *config.Config) *ClashClient {
	if cfg == nil || !cfg.ClashAPI.IsEnabled() {
		return nil
	}
	base := strings.TrimSpace(cfg.ClashAPI.URL)
	if base == "" {
		return nil
	}
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	base = strings.TrimRight(base, "/")
	return &ClashClient{
		BaseURL: base,
		Secret:  cfg.ClashAPI.Secret,
		HTTP:    &http.Client{Timeout: 2 * time.Second},
	}
}

// Snapshot fetches /version and /connections in sequence. Any per-endpoint
// failure leaves the corresponding snapshot field zero and records the cause
// in Err — the snapshot is still returned so UI can render partial data.
func (c *ClashClient) Snapshot(ctx context.Context) ClashSnapshot {
	snap := ClashSnapshot{At: time.Now()}
	if c == nil {
		snap.Err = "clash_api not configured"
		return snap
	}

	if version, err := c.fetchVersion(ctx); err == nil {
		snap.Version = version
	} else {
		// Probe failure: surface as Err and skip /connections — sing-box is
		// not reachable, so the second call would just time out.
		snap.Err = err.Error()
		return snap
	}

	if conns, up, down, err := c.fetchConnections(ctx); err != nil {
		snap.Err = err.Error()
	} else {
		snap.Connections = conns
		snap.UploadTotal = up
		snap.DownloadTotal = down
	}

	return snap
}

// SelectorNow returns the active outbound of selector `tag` (clash_api
// GET /proxies/<tag>, field `now`).
func (c *ClashClient) SelectorNow(ctx context.Context, tag string) (string, error) {
	body, err := c.get(ctx, "/proxies/"+url.PathEscape(tag))
	if err != nil {
		return "", err
	}
	var v struct {
		Now string `json:"now"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", err
	}
	return v.Now, nil
}

// SwitchSelector activates `outbound` on selector `tag` (clash_api
// PUT /proxies/<tag>). The only mutating clash_api call in the codebase —
// used by hot profile switching (singbox.profile_switch: hot).
func (c *ClashClient) SwitchSelector(ctx context.Context, tag, outbound string) error {
	payload, err := json.Marshal(map[string]string{"name": outbound})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		c.BaseURL+"/proxies/"+url.PathEscape(tag), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.Secret)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *ClashClient) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if c.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.Secret)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func (c *ClashClient) fetchVersion(ctx context.Context) (string, error) {
	body, err := c.get(ctx, "/version")
	if err != nil {
		return "", err
	}
	return parseClashVersion(body)
}

func parseClashVersion(body []byte) (string, error) {
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return "", err
	}
	return v.Version, nil
}

func (c *ClashClient) fetchConnections(ctx context.Context) ([]ClashConn, uint64, uint64, error) {
	body, err := c.get(ctx, "/connections")
	if err != nil {
		return nil, 0, 0, err
	}
	return parseConnections(body)
}

type wireMetadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationIP   string `json:"destinationIP"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	// Generic clash spec carries `process` (basename). Sing-box's clash_api
	// emits `processPath` (full Windows path) instead — and never populates
	// `process` — so we must read both and fall back to basename of
	// processPath. Pre-fix the TUI showed PROC=- for every row even though
	// the JSON clearly carried processPath=C:\...\app.exe.
	Process     string `json:"process"`
	ProcessPath string `json:"processPath"`
}

type wireConnection struct {
	ID          string       `json:"id"`
	Metadata    wireMetadata `json:"metadata"`
	Upload      uint64       `json:"upload"`
	Download    uint64       `json:"download"`
	Start       time.Time    `json:"start"`
	Chains      []string     `json:"chains"`
	Rule        string       `json:"rule"`
	RulePayload string       `json:"rulePayload"`
}

type wireConnections struct {
	DownloadTotal uint64           `json:"downloadTotal"`
	UploadTotal   uint64           `json:"uploadTotal"`
	Connections   []wireConnection `json:"connections"`
}

func parseConnections(body []byte) ([]ClashConn, uint64, uint64, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, 0, 0, nil
	}
	var w wireConnections
	if err := json.Unmarshal([]byte(trimmed), &w); err != nil {
		return nil, 0, 0, err
	}
	out := make([]ClashConn, 0, len(w.Connections))
	for _, wc := range w.Connections {
		out = append(out, ClashConn{
			ID:          wc.ID,
			Process:     processNameFromMetadata(wc.Metadata),
			Host:        wc.Metadata.Host,
			SrcIP:       wc.Metadata.SourceIP,
			SrcPort:     wc.Metadata.SourcePort,
			DstIP:       wc.Metadata.DestinationIP,
			DstPort:     wc.Metadata.DestinationPort,
			Network:     wc.Metadata.Network,
			Upload:      wc.Upload,
			Download:    wc.Download,
			Start:       wc.Start,
			Chains:      wc.Chains,
			Rule:        wc.Rule,
			RulePayload: wc.RulePayload,
		})
	}
	return out, w.UploadTotal, w.DownloadTotal, nil
}

// processNameFromMetadata extracts a display-friendly process name. Order of
// preference: metadata.process (basename, clash spec) → basename of
// metadata.processPath (sing-box's actual output) → empty. Strips both
// Windows ("\\") and POSIX ("/") path separators so the helper also handles
// cross-engine clash exports cleanly.
func processNameFromMetadata(m wireMetadata) string {
	if proc := strings.TrimSpace(m.Process); proc != "" {
		return proc
	}
	path := strings.TrimSpace(m.ProcessPath)
	if path == "" {
		return ""
	}
	if idx := strings.LastIndexAny(path, "\\/"); idx >= 0 && idx+1 < len(path) {
		return path[idx+1:]
	}
	return path
}

// AggregateByOutbound sums upload + download bytes per outermost chain step.
// Useful for per-client traffic indicators in the UI.
func AggregateByOutbound(conns []ClashConn) map[string]uint64 {
	out := make(map[string]uint64)
	for _, c := range conns {
		ob := c.Outbound()
		if ob == "" {
			continue
		}
		out[ob] += c.Upload + c.Download
	}
	return out
}
