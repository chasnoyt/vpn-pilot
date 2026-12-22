package logger

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"gopkg.in/natefinch/lumberjack.v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

const (
	backupTimeFormat = "2006-01-02T15-04-05.000"
	compressSuffix   = ".gz"
)

// TestSessionEnv names the environment variable a test harness sets to label
// every line this process — and every child it spawns, since exec inherits the
// environment — writes to the log file. Production never sets it, so the field
// is absent in a real watchdog.log.
//
// It exists because a test once drove the supervisor far enough to append a
// runtime-alert line to the machine's live bin/watchdog.log (B92 class, B140):
// the machine's config.yaml carries an ABSOLUTE logging.file, so isolating the
// child's working directory does not protect the forensic log — only never
// loading that config in a test does. The stamp makes such a line
// self-identifying instead of indistinguishable from a real incident, and
// cmd/watchdog's TestMain fails the package when the stamp shows up there.
const TestSessionEnv = "VPN_PILOT_TEST_SESSION"

// New builds a zerolog.Logger writing plain JSON to a rotating file (always) plus
// stdout in headless mode. In UI mode stdout belongs to Bubbletea, so the UI pulls
// structured entries from the event bus instead.
func New(cfg config.Logging, headless bool) (zerolog.Logger, io.Closer) {
	maxBackups := cfg.MaxBackups
	if maxBackups < 0 {
		maxBackups = 0
	}
	lumberjackMaxBackups := maxBackups
	if maxBackups == 0 {
		// Lumberjack treats 0 as "keep all"; watchdog treats it as
		// "do not keep rotated logs". Config-level "unset" never lands here —
		// applyDefaults fills it with a positive retention default; reaching 0
		// means a negative opt-in (clamped above) or a direct caller (tests).
		lumberjackMaxBackups = 1
	}

	baseFile := &lumberjack.Logger{
		Filename:   cfg.File,
		MaxSize:    cfg.MaxSizeMB,
		MaxBackups: lumberjackMaxBackups,
		MaxAge:     30,
		Compress:   false,
	}
	file := io.WriteCloser(baseFile)
	if maxBackups == 0 {
		file = &deleteBackupsWriter{
			Logger:    baseFile,
			filename:  cfg.File,
			maxSizeMB: cfg.MaxSizeMB,
		}
	}

	var writer io.Writer = file
	if headless {
		writer = io.MultiWriter(os.Stdout, file)
	}

	zerolog.TimeFieldFormat = time.RFC3339
	ctx := zerolog.New(writer).With().Timestamp()
	if id := strings.TrimSpace(os.Getenv(TestSessionEnv)); id != "" {
		ctx = ctx.Str("test_session", id)
	}
	return ctx.Logger(), file
}

type deleteBackupsWriter struct {
	*lumberjack.Logger
	filename  string
	maxSizeMB int
}

func (w *deleteBackupsWriter) Write(p []byte) (int, error) {
	rotating := writeWillRotate(w.filename, w.maxSizeMB, len(p))
	n, err := w.Logger.Write(p)
	if rotating {
		cleanupRotatedLogs(w.filename)
	}
	return n, err
}

func writeWillRotate(filename string, maxSizeMB int, writeLen int) bool {
	if filename == "" || maxSizeMB <= 0 || writeLen <= 0 {
		return false
	}
	info, err := os.Stat(filename)
	if err != nil || info.IsDir() {
		return false
	}
	maxBytes := int64(maxSizeMB) * 1024 * 1024
	return info.Size() >= maxBytes || info.Size()+int64(writeLen) > maxBytes
}

func cleanupRotatedLogs(filename string) {
	if filename == "" {
		return
	}
	dir := filepath.Dir(filename)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	base := filepath.Base(filename)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	for _, entry := range entries {
		if entry.IsDir() || !isRotatedLogName(entry.Name(), prefix, ext) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, entry.Name()))
	}
}

func isRotatedLogName(name, prefix, ext string) bool {
	return hasBackupTimestamp(name, prefix, ext) ||
		hasBackupTimestamp(name, prefix, ext+compressSuffix)
}

func hasBackupTimestamp(name, prefix, suffix string) bool {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	stamp := name[len(prefix) : len(name)-len(suffix)]
	_, err := time.Parse(backupTimeFormat, stamp)
	return err == nil
}

// ForwardRuntimeAlert writes one RuntimeAlert finding to the log as well.
//
// RuntimeAlert events only ever reached the TUI attention queue, which is
// in-memory and disappears with the chip: a burst of `socks5: request
// rejected` could raise an alert, clear an hour later, and leave zero trace in
// watchdog.log — and in --headless there is no attention queue at all, so the
// finding vanished entirely. Post-incident the operator then sees the raw
// symptom lines with nothing saying pilot recognised them. Emitters call this
// alongside the bus publish; they own their own rate limiting, so this does not
// dedupe.
//
// Level maps SevWarn -> WARN, SevError -> ERROR, and SevInfo (the upsert-clear
// signal) -> INFO with a "cleared" prefix, so the log shows both edges of an
// alert's lifetime.
func ForwardRuntimeAlert(log zerolog.Logger, bus *events.Bus, f events.ConfigFinding) {
	msg := strings.TrimSpace(f.Message)
	if msg == "" {
		msg = strings.TrimSpace(f.Suggestion)
	}
	if msg == "" {
		return
	}
	field := strings.TrimSpace(f.Field)
	if field == "" {
		field = "runtime"
	}
	lvl := events.LvlInfo
	prefix := "runtime-alert cleared"
	switch {
	case f.Level >= events.SevError:
		lvl, prefix = events.LvlError, "runtime-alert"
	case f.Level >= events.SevWarn:
		lvl, prefix = events.LvlWarn, "runtime-alert"
	}
	line := prefix + "[" + field + "]: " + msg
	if cta := strings.TrimSpace(f.Suggestion); cta != "" && f.Level >= events.SevWarn {
		line += " -> " + cta
	}
	Forward(log, bus, lvl, events.SrcSupervisor, strings.TrimSpace(f.Client), line)
}

// Forward publishes a log entry to both the zerolog sink and the UI bus.
// Callers use this instead of calling zerolog + bus separately. `client` is
// the client key (e.g. "ov-home") to attribute the line to a specific row in
// the TUI; pass "" for global/supervisor/sing-box lines.
func Forward(log zerolog.Logger, bus *events.Bus, lvl events.Level, src events.Source, client, msg string) {
	entry := events.LogEntry{At: time.Now(), Level: lvl, Source: src, Msg: msg, Client: client}
	select {
	case bus.Logs <- entry:
	default:
		// drop if UI is slow; file still captures via zerolog below
	}
	ctx := log.With().Str("src", src.String())
	if client != "" {
		ctx = ctx.Str("client", client)
	}
	ev := ctx.Logger()
	switch lvl {
	case events.LvlDebug:
		ev.Debug().Msg(msg)
	case events.LvlInfo:
		ev.Info().Msg(msg)
	case events.LvlWarn:
		ev.Warn().Msg(msg)
	case events.LvlError:
		ev.Error().Msg(msg)
	}
}
