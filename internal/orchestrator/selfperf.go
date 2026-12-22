package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/winproc"
)

// Supervisor self-sampler — observation-only, the sibling of the sing-box
// sampler (singboxperf.go). Motivation (2026-10-02): every network outage
// since 2026-09-29 pushed watchdog.exe itself to 0.5-3 cores while sing-box
// sat at 2-10%, and the only record was an external per-process logger whose
// numbers a host stall distorts. This series puts the supervisor's own CPU
// next to sing-box's in watchdog.log, and when the supervisor crosses
// selfPerfProfilePercent it captures a CPU profile plus a goroutine dump, so
// the next storm names the guilty code path instead of a process.

// selfPerfProfilePercent triggers a profile capture (share of one core over
// the sampler window). Measured steady state is ~5-12% with the TUI open.
var selfPerfProfilePercent = 50.0

// selfPerfWarnPercent logs the sample at WARN (rate-limited) below the
// capture threshold.
var selfPerfWarnPercent = 30.0

// selfPerfProfileDuration is the CPU profile length; the storm it explains
// lasts minutes, so 20s inside it is representative.
var selfPerfProfileDuration = 20 * time.Second

// selfPerfProfileCooldown bounds captures to one per storm.
var selfPerfProfileCooldown = 15 * time.Minute

// selfPerfKeepProfiles is how many capture sets stay on disk.
const selfPerfKeepProfiles = 5

// selfPerfRequestFile is the manual trigger: a file of this name in the
// profile directory makes the next sample capture a set regardless of load
// (B160.rest). The automatic threshold never fires at the 7-12% of a core the
// supervisor costs at rest, so that background could not be attributed.
// Only the file's existence matters; it is removed when the request is taken.
//
//	New-Item -Force bin\profiles\capture.request
const selfPerfRequestFile = "capture.request"

// selfProfilePatterns are the files of one capture set, as prune globs.
var selfProfilePatterns = []string{"watchdog-cpu-*.pprof", "watchdog-goroutines-*.txt", "watchdog-allocs-*.pprof"}

type selfPerfState struct {
	cpu         time.Duration
	at          time.Time
	lastWarn    time.Time
	lastCapture time.Time
	capturing   atomic.Bool
}

// selfPerfVerdict maps one sample to what the sampler does with it.
type selfPerfVerdict int

const (
	selfPerfDebug selfPerfVerdict = iota
	selfPerfWarn
	selfPerfCapture
)

func classifySelfPerf(pct float64, now time.Time, st *selfPerfState, canCapture bool) selfPerfVerdict {
	if pct >= selfPerfProfilePercent && canCapture && !st.capturing.Load() &&
		(st.lastCapture.IsZero() || now.Sub(st.lastCapture) >= selfPerfProfileCooldown) {
		return selfPerfCapture
	}
	if pct >= selfPerfWarnPercent && (st.lastWarn.IsZero() || now.Sub(st.lastWarn) >= singboxPerfWarnCooldown) {
		return selfPerfWarn
	}
	return selfPerfDebug
}

// sampleSelfPerf takes one sample of the supervisor's own process.
func (o *Orchestrator) sampleSelfPerf(ctx context.Context, st *selfPerfState) {
	cpu, err := winproc.ProcessCPUTime(uint32(os.Getpid()))
	if err != nil {
		return
	}
	now := time.Now()
	prevCPU, prevAt := st.cpu, st.at
	st.cpu, st.at = cpu, now
	if prevAt.IsZero() {
		return
	}
	wall := now.Sub(prevAt)
	if wall <= 0 {
		return
	}
	pct := float64(cpu-prevCPU) / float64(wall) * 100
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	line := fmt.Sprintf("watchdog perf: cpu=%.1f%% (%s over %s) goroutines=%d heap=%dMB gc=%d",
		pct, (cpu - prevCPU).Round(10*time.Millisecond), wall.Round(time.Second),
		runtime.NumGoroutine(), ms.HeapAlloc>>20, ms.NumGC)

	dir := o.selfProfileDir()
	stamp := now.Format("20060102-150405")
	// A manual request is independent of the storm cooldown: it neither
	// consumes nor waits for it. A request that arrives mid-capture stays on
	// disk for the next sample.
	if dir != "" && !st.capturing.Load() && takeSelfProfileRequest(dir) {
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("%s — profile requested (%s); capturing a %s CPU profile to %s (watchdog-cpu-%s.pprof)",
				line, selfPerfRequestFile, selfPerfProfileDuration, dir, stamp))
		o.startSelfProfileCapture(ctx, st, dir, stamp)
		return
	}
	switch classifySelfPerf(pct, now, st, dir != "") {
	case selfPerfCapture:
		st.lastCapture, st.lastWarn = now, now
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("%s — supervisor CPU storm; capturing a %s CPU profile to %s (watchdog-cpu-%s.pprof)",
				line, selfPerfProfileDuration, dir, stamp))
		o.startSelfProfileCapture(ctx, st, dir, stamp)
	case selfPerfWarn:
		st.lastWarn = now
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "", line+" — supervisor CPU above normal")
	default:
		logger.Forward(o.log, o.bus, events.LvlDebug, events.SrcSupervisor, "", line)
	}
}

// startSelfProfileCapture runs one capture in the background and logs where
// it landed.
func (o *Orchestrator) startSelfProfileCapture(ctx context.Context, st *selfPerfState, dir, stamp string) {
	st.capturing.Store(true)
	go func() {
		defer st.capturing.Store(false)
		cpuPath, err := captureSelfProfile(ctx, dir, stamp, selfPerfProfileDuration)
		if err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				"watchdog perf: profile capture failed: "+err.Error())
			return
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"watchdog perf: profile written "+cpuPath+" (go tool pprof -top bin\\watchdog.exe <file>)")
	}()
}

// takeSelfProfileRequest reports whether a manual capture was requested and
// consumes the request. A request file that cannot be removed is ignored, so
// it cannot turn into a capture on every sample.
func takeSelfProfileRequest(dir string) bool {
	return os.Remove(filepath.Join(dir, selfPerfRequestFile)) == nil
}

// selfProfileDir is <log dir>/profiles; "" when no log file is configured.
func (o *Orchestrator) selfProfileDir() string {
	cfg := o.cfg()
	if cfg == nil || strings.TrimSpace(cfg.Logging.File) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(cfg.Logging.File), "profiles")
}

// captureSelfProfile writes a CPU profile of `dur`, a goroutine dump and an
// allocation profile into dir, then prunes older sets down to
// selfPerfKeepProfiles. Returns the CPU profile path.
func captureSelfProfile(ctx context.Context, dir, stamp string, dur time.Duration) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	cpuPath := filepath.Join(dir, "watchdog-cpu-"+stamp+".pprof")
	f, err := os.Create(cpuPath)
	if err != nil {
		return "", err
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		f.Close()
		os.Remove(cpuPath)
		return "", err
	}
	// Goroutines at the start of the window: the storm is in progress now.
	if g, err := os.Create(filepath.Join(dir, "watchdog-goroutines-"+stamp+".txt")); err == nil {
		_ = pprof.Lookup("goroutine").WriteTo(g, 1)
		g.Close()
	}
	t := time.NewTimer(dur)
	select {
	case <-t.C:
	case <-ctx.Done():
		t.Stop()
	}
	pprof.StopCPUProfile()
	if err := f.Close(); err != nil {
		return "", err
	}
	// Allocations since process start (sampled): the CPU profile cannot say
	// who feeds the GC, and the Windows sampler over-weights parked threads.
	if a, err := os.Create(filepath.Join(dir, "watchdog-allocs-"+stamp+".pprof")); err == nil {
		_ = pprof.Lookup("allocs").WriteTo(a, 0)
		a.Close()
	}
	pruneSelfProfiles(dir, selfPerfKeepProfiles)
	return cpuPath, nil
}

// pruneSelfProfiles keeps the newest `keep` files of each capture kind. Names
// carry a sortable timestamp, so lexical order is chronological.
func pruneSelfProfiles(dir string, keep int) {
	for _, pattern := range selfProfilePatterns {
		files, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil || len(files) <= keep {
			continue
		}
		sort.Strings(files)
		for _, old := range files[:len(files)-keep] {
			_ = os.Remove(old)
		}
	}
}
