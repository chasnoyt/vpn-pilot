package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/portconflict"
)

// B1: a fast watchdog restart races the OS releasing the previous sing-box's
// listen sockets (clash-api :9090, http-bridge :18080 — the B84 incident
// class). sing-box fails the bind instead of waiting, so before starting it
// we probe each TCP listen address with net.Listen until free. Capped at
// 15s; on timeout sing-box is held in StateConfigError with a bind-conflict
// event instead of being started into a guaranteed FATAL/restart loop.

const (
	portWaitInterval = 500 * time.Millisecond
)

var portWaitTimeout = 15 * time.Second

// lookupPortConflictForWait is a test seam. Production uses the same native
// lookup as the activator fast-fail classifier.
var lookupPortConflictForWait = portconflict.Lookup

// singBoxListenAddrs extracts local TCP listen addresses from a generated
// sing-box JSON: every inbound with a listen_port plus the clash_api
// external_controller. Best-effort like validateSingBoxConfig: any read or
// parse error returns nil — startup must never block on unparseable JSON.
func singBoxListenAddrs(jsonPath string) []string {
	if jsonPath == "" {
		return nil
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil
	}
	var parsed struct {
		Inbounds []struct {
			Listen     string `json:"listen"`
			ListenPort int    `json:"listen_port"`
		} `json:"inbounds"`
		Experimental struct {
			ClashAPI struct {
				ExternalController string `json:"external_controller"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(addr string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}
	for _, in := range parsed.Inbounds {
		if in.ListenPort <= 0 {
			continue // tun inbound — nothing binds a TCP port
		}
		host := in.Listen
		if host == "" {
			host = "127.0.0.1"
		}
		add(net.JoinHostPort(host, strconv.Itoa(in.ListenPort)))
	}
	add(parsed.Experimental.ClashAPI.ExternalController)
	return out
}

// waitForPortsFree probes every addr with net.Listen until it binds or the
// timeout/ctx expires, and returns the addrs still busy (nil = all free).
// timeout 0 means a single probe pass.
func waitForPortsFree(ctx context.Context, addrs []string, timeout time.Duration) []string {
	pending := map[string]bool{}
	for _, a := range addrs {
		pending[a] = true
	}
	deadline := time.Now().Add(timeout)
	for {
		for a := range pending {
			if l, err := net.Listen("tcp", a); err == nil {
				l.Close()
				delete(pending, a)
			}
		}
		if len(pending) == 0 || ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(portWaitInterval):
		}
	}
	out := make([]string, 0, len(pending))
	for a := range pending {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

type singBoxPortConflictError struct {
	addrs  []string
	detail map[string]string
}

func (e *singBoxPortConflictError) Error() string {
	if len(e.addrs) == 0 {
		return "sing-box listen port is already in use"
	}
	addr := e.addrs[0]
	port := e.detail["port"]
	process := e.detail["process"]
	pid := e.detail["pid"]
	switch {
	case port != "" && process != "" && pid != "":
		return fmt.Sprintf("sing-box listen address %s is already in use by %s (PID %s); free port %s and restart", addr, process, pid, port)
	case port != "" && process != "":
		return fmt.Sprintf("sing-box listen address %s is already in use by %s; free port %s and restart", addr, process, port)
	case port != "":
		return fmt.Sprintf("sing-box listen address %s is already in use; free port %s and restart", addr, port)
	default:
		return fmt.Sprintf("sing-box listen address %s is already in use; free it and restart", addr)
	}
}

func (e *singBoxPortConflictError) category() string {
	return string(activator.FastFailBindConflict)
}

func (e *singBoxPortConflictError) detailMap() map[string]string {
	return e.detail
}

func newSingBoxPortConflictError(addrs []string) *singBoxPortConflictError {
	sorted := append([]string(nil), addrs...)
	sort.Strings(sorted)
	detail := map[string]string{}
	if len(sorted) > 0 {
		host, portText, err := net.SplitHostPort(sorted[0])
		if err == nil {
			if host != "" {
				detail["host"] = host
			}
			if portText != "" {
				detail["port"] = portText
			}
			if port, convErr := strconv.Atoi(portText); convErr == nil {
				if listener, lookupErr := lookupPortConflictForWait(port); lookupErr == nil {
					if listener.PID != 0 {
						detail["pid"] = strconv.Itoa(listener.PID)
					}
					if listener.ProcessName != "" {
						detail["process"] = listener.ProcessName
					}
				}
			}
		}
	}
	if len(detail) == 0 {
		detail = nil
	}
	return &singBoxPortConflictError{addrs: sorted, detail: detail}
}

// waitForSingBoxPorts blocks startSingBox until the ports the generated
// config wants are released. Silent and instant on the happy path (single
// probe pass); logs only when an actual wait happens. If a port stays busy,
// returns a categorized bind-conflict error so the caller can hold sing-box
// without starting a doomed child process.
func (o *Orchestrator) waitForSingBoxPorts(ctx context.Context) error {
	addrs := singBoxListenAddrs(o.singBoxJSONPathForValidate())
	if len(addrs) == 0 {
		return nil
	}
	busy := waitForPortsFree(ctx, addrs, 0)
	if len(busy) == 0 {
		return nil
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("sing-box ports still held (%s) - waiting up to %s for the previous owner to release them",
			strings.Join(busy, ", "), portWaitTimeout))
	start := time.Now()
	busy = waitForPortsFree(ctx, busy, portWaitTimeout)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(busy) > 0 {
		err := newSingBoxPortConflictError(busy)
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("ports still busy after %s (%s) - holding sing-box in config error: %v",
				portWaitTimeout, strings.Join(busy, ", "), err))
		return err
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("sing-box ports released after %s", time.Since(start).Round(100*time.Millisecond)))
	return nil
}
