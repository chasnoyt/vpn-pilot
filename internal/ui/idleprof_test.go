//go:build idleprof

package ui

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	xwindows "github.com/charmbracelet/x/windows"
	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/winproc"
)

// Idle-cost harness: runs the production dashboard model inside a real
// tea.Program (renderer on, output discarded) with the live config and the
// real periodic commands, then reports process CPU over a quiet window.
//
//	go test -tags=idleprof -run TestIdleProfile -count=1 -v ./internal/ui/
//
// Env: IDLEPROF_CONFIG (required), IDLEPROF_LOG (seed the log ring),
// IDLEPROF_FROZEN (client name to put into Frozen), IDLEPROF_FOCUS=0|1,
// IDLEPROF_W / IDLEPROF_H, IDLEPROF_SECS, IDLEPROF_OUT (cpu profile path).
func TestIdleProfile(t *testing.T) {
	cfgPath := os.Getenv("IDLEPROF_CONFIG")
	if cfgPath == "" {
		t.Skip("IDLEPROF_CONFIG not set")
	}
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	w, h := envInt("IDLEPROF_W", 180), envInt("IDLEPROF_H", 50)
	secs := envInt("IDLEPROF_SECS", 30)
	focused := os.Getenv("IDLEPROF_FOCUS") != "0"
	frozen := os.Getenv("IDLEPROF_FROZEN")

	rows := profileClientRowsFromConfig(cfg)
	m := newModelWithProfiles(cfg.Supervisor.MaxRestarts, cfg.DefaultProfile, rows, make(chan events.Command, 256))
	m.ensureRuntimeState()
	m.frame.enablePacing()
	m.width, m.height = w, h
	m.rebuildLogView()
	m.cfg = cfg
	m.cfgPath = cfgPath
	m.autoLiveAdd = true
	m.SetClashClient(probe.NewClashClient(cfg))
	if logPath := os.Getenv("IDLEPROF_LOG"); logPath != "" {
		m.appendLogs(idleprofLogTail(t, logPath, logRingCap))
	}
	fc := m.frame
	clients := rows[cfg.DefaultProfile]

	p := tea.NewProgram(m,
		tea.WithInput(nil),
		tea.WithOutput(io.Discard),
		tea.WithWindowSize(w, h),
		tea.WithoutSignalHandler(),
		tea.WithColorProfile(colorprofile.TrueColor),
	)

	type result struct {
		cpu, wall            time.Duration
		builds, deferred     int
		gc                   uint32
		alloc                uint64
		lastBuild            time.Duration
		goroutines           int
	}
	resCh := make(chan result, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		now := time.Now()
		p.Send(eventMsg(events.Event{Kind: events.Running, PID: 4242, At: now}))
		for i, c := range clients {
			p.Send(eventMsg(events.Event{Kind: events.Running, Client: c.Name, PID: 5000 + i, At: now}))
		}
		if frozen != "" {
			p.Send(eventMsg(events.Event{Kind: events.Frozen, Client: frozen, At: now}))
		}
		if !focused {
			p.Send(tea.BlurMsg{})
		}
		time.Sleep(10 * time.Second) // startup delay + first scans

		var f *os.File
		if out := os.Getenv("IDLEPROF_OUT"); out != "" {
			if f, err = os.Create(out); err == nil {
				_ = pprof.StartCPUProfile(f)
			}
		}
		var ms0, ms1 runtime.MemStats
		runtime.ReadMemStats(&ms0)
		cpu0, _ := winproc.ProcessCPUTime(uint32(os.Getpid()))
		b0, d0 := fc.builds, fc.deferred
		t0 := time.Now()
		time.Sleep(time.Duration(secs) * time.Second)
		wall := time.Since(t0)
		cpu1, _ := winproc.ProcessCPUTime(uint32(os.Getpid()))
		runtime.ReadMemStats(&ms1)
		if f != nil {
			pprof.StopCPUProfile()
			f.Close()
		}
		resCh <- result{
			cpu: cpu1 - cpu0, wall: wall,
			builds: fc.builds - b0, deferred: fc.deferred - d0,
			gc: ms1.NumGC - ms0.NumGC, alloc: ms1.TotalAlloc - ms0.TotalAlloc,
			lastBuild: fc.buildDur, goroutines: runtime.NumGoroutine(),
		}
		p.Quit()
	}()
	if _, err := p.Run(); err != nil {
		t.Fatalf("program: %v", err)
	}
	r := <-resCh
	fmt.Printf("IDLEPROF size=%dx%d focused=%v frozen=%q clients=%d | cpu=%.1f%% (%s over %s) frames=%d (%.2f/s) deferred=%d lastBuild=%s | gc=%d (%.1f/30s) alloc=%.1fMB/s goroutines=%d\n",
		w, h, focused, frozen, len(clients),
		float64(r.cpu)/float64(r.wall)*100, r.cpu.Round(10*time.Millisecond), r.wall.Round(time.Second),
		r.builds, float64(r.builds)/r.wall.Seconds(), r.deferred, r.lastBuild.Round(100*time.Microsecond),
		r.gc, float64(r.gc)*30/r.wall.Seconds(), float64(r.alloc)/r.wall.Seconds()/(1<<20), r.goroutines)
}

// TestIdleInputPoll measures what the TUI library's Windows input reader costs
// at rest. ultraviolet's streamData peeks the console input queue in a loop:
// a fresh 4096-record buffer (~80 KB) and one PeekConsoleInput per iteration,
// then a 10 ms sleep. The loop below is that loop, alone in the process.
// IDLEPROF_POLL_BUF / IDLEPROF_POLL_MS vary the buffer and the sleep;
// IDLEPROF_POLL_REUSE=1 allocates the buffer once.
//
//	go test -tags=idleprof -run TestIdleInputPoll -count=1 -v ./internal/ui/
func TestIdleInputPoll(t *testing.T) {
	name, _ := windows.UTF16PtrFromString("CONIN$")
	conin, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Skipf("no console input handle: %v", err)
	}
	defer windows.CloseHandle(conin)
	bufLen := uint32(envInt("IDLEPROF_POLL_BUF", 4096))
	pause := time.Duration(envInt("IDLEPROF_POLL_MS", 10)) * time.Millisecond
	reuse := os.Getenv("IDLEPROF_POLL_REUSE") == "1"
	secs := envInt("IDLEPROF_SECS", 20)

	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	cpu0, _ := winproc.ProcessCPUTime(uint32(os.Getpid()))
	t0 := time.Now()
	polls, failed := 0, 0
	var inPeek time.Duration
	records := make([]xwindows.InputRecord, bufLen)
	for time.Since(t0) < time.Duration(secs)*time.Second {
		if !reuse {
			records = make([]xwindows.InputRecord, bufLen)
		}
		var read uint32
		p0 := time.Now()
		if err := xwindows.PeekConsoleInput(conin, &records[0], bufLen, &read); err != nil {
			failed++
		}
		inPeek += time.Since(p0)
		polls++
		time.Sleep(pause)
	}
	wall := time.Since(t0)
	cpu1, _ := winproc.ProcessCPUTime(uint32(os.Getpid()))
	runtime.ReadMemStats(&ms1)
	fmt.Printf("IDLEPOLL buf=%d pause=%s reuse=%v | cpu=%.1f%% (%s over %s) polls=%.0f/s failed=%d peek=%s/call | gc=%.1f/30s alloc=%.1fMB/s\n",
		bufLen, pause, reuse, float64(cpu1-cpu0)/float64(wall)*100, (cpu1 - cpu0).Round(10*time.Millisecond), wall.Round(time.Second),
		float64(polls)/wall.Seconds(), failed, (inPeek / time.Duration(polls)).Round(time.Microsecond),
		float64(ms1.NumGC-ms0.NumGC)*30/wall.Seconds(), float64(ms1.TotalAlloc-ms0.TotalAlloc)/wall.Seconds()/(1<<20))
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func idleprofLogTail(t *testing.T, path string, n int) []events.LogEntry {
	f, err := os.Open(path)
	if err != nil {
		t.Logf("log seed skipped: %v", err)
		return nil
	}
	defer f.Close()
	var all []events.LogEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<22)
	for sc.Scan() {
		var l struct {
			Level, Src, Time, Message, Client string
		}
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			continue
		}
		e := events.LogEntry{Msg: l.Message, Client: l.Client}
		e.At, _ = time.Parse(time.RFC3339, l.Time)
		switch l.Level {
		case "debug":
			e.Level = events.LvlDebug
		case "warn":
			e.Level = events.LvlWarn
		case "error":
			e.Level = events.LvlError
		default:
			e.Level = events.LvlInfo
		}
		switch l.Src {
		case "singbox":
			e.Source = events.SrcSingBox
		case "ui":
			e.Source = events.SrcUI
		case "activator":
			e.Source = events.SrcActivator
		default:
			e.Source = events.SrcSupervisor
		}
		all = append(all, e)
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}
