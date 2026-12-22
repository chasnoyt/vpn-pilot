//go:build windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/logger"
)

// The live-log tripwire (B140, B92 class).
//
// A test once drove the supervisor far enough to append a runtime-alert line
// to the machine's real bin/watchdog.log. The line was indistinguishable from
// a live one and nearly passed for evidence during an incident review. The
// mechanism is not exotic: this machine's config.yaml carries an ABSOLUTE
// logging.file, so a test that loads it writes into the forensic log no matter
// what working directory the test process has.
//
// Two halves make a recurrence loud instead of silent:
//   - logger.TestSessionEnv stamps every line written under `go test` with a
//     per-run session id (children inherit the environment, so a spawned
//     watchdog.exe is stamped too);
//   - checkLiveLogWrites, called from TestMain after the package's tests, reads
//     only what was appended while the tests ran and fails the package if the
//     session id shows up there.
//
// The tripwire cannot use mtime (the live supervisor appends every ~30 s on a
// developer machine) — the stamp is what makes the check specific.

// logSnapshot remembers a file's size before the tests ran. Size -1 means the
// file did not exist yet.
type logSnapshot struct {
	path string
	size int64
}

// liveLogCandidates lists the log files a stray test write would land in:
// whatever logging.file the machine's config.yaml names (absolute or relative
// to the repo root), plus the repo's conventional bin/watchdog.log.
func liveLogCandidates(repoRoot string) []string {
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		abs := filepath.Clean(p)
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(repoRoot, abs)
		}
		for _, seen := range out {
			if strings.EqualFold(seen, abs) {
				return
			}
		}
		out = append(out, abs)
	}
	add(configuredLogFile(filepath.Join(repoRoot, "config.yaml")))
	add(filepath.Join(repoRoot, "bin", "watchdog.log"))
	return out
}

// configuredLogFile reads just logging.file out of a config YAML. Everything
// else in the file is ignored on purpose: the tripwire must not depend on the
// config validating, and it must not carry any other value out of a file that
// can hold credentials.
func configuredLogFile(cfgPath string) string {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return ""
	}
	var doc struct {
		Logging struct {
			File string `yaml:"file"`
		} `yaml:"logging"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return ""
	}
	return strings.TrimSpace(doc.Logging.File)
}

func snapshotLogs(paths []string) []logSnapshot {
	out := make([]logSnapshot, 0, len(paths))
	for _, p := range paths {
		size := int64(-1)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			size = st.Size()
		}
		out = append(out, logSnapshot{path: p, size: size})
	}
	return out
}

// scanAppended returns the lines added to path after offset that contain
// marker. A file shorter than the offset was rotated mid-run, so it is read
// from the start. Lines are truncated: the point is to name the writer, not to
// copy log content into test output.
func scanAppended(path string, offset int64, marker string, maxHits int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if offset < 0 || offset > st.Size() {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}

	var hits []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, marker) {
			continue
		}
		if len(line) > 160 {
			line = line[:160] + "…"
		}
		hits = append(hits, line)
		if len(hits) >= maxHits {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return hits, err
	}
	return hits, nil
}

// checkLiveLogWrites reports every live log that grew a line carrying this
// run's session id. An empty result means no test wrote into a forensic log.
func checkLiveLogWrites(before []logSnapshot, marker string) []string {
	var problems []string
	for _, snap := range before {
		offset := snap.size
		if offset < 0 {
			offset = 0
		}
		hits, err := scanAppended(snap.path, offset, marker, 3)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: could not be checked: %v", snap.path, err))
			continue
		}
		for _, hit := range hits {
			problems = append(problems, fmt.Sprintf("%s: %s", snap.path, hit))
		}
	}
	return problems
}

// repoRootDir resolves the repository root from this package's directory,
// which is the working directory of every test in the package.
func repoRootDir() string {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		return ""
	}
	return root
}

func TestScanAppended_ReportsOnlyMarkedLinesAddedAfterTheOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	head := `{"level":"info","message":"live line before the run"}
{"level":"info","test_session":"older-run","message":"stale marker, not ours"}
`
	if err := os.WriteFile(path, []byte(head), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	offset := st.Size()

	tail := `{"level":"info","message":"live line during the run"}
{"level":"error","test_session":"run-42","message":"runtime-alert[runtime.tun.tcp_plane]: test wrote this"}
`
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(tail); err != nil {
		t.Fatal(err)
	}
	f.Close()

	hits, err := scanAppended(path, offset, "run-42", 3)
	if err != nil {
		t.Fatalf("scanAppended: %v", err)
	}
	if len(hits) != 1 || !strings.Contains(hits[0], "tun.tcp_plane") {
		t.Fatalf("hits = %v, want the one line carrying run-42", hits)
	}

	quiet, err := scanAppended(path, offset, "run-43", 3)
	if err != nil {
		t.Fatalf("scanAppended: %v", err)
	}
	if len(quiet) != 0 {
		t.Fatalf("hits = %v, want none for a session id nothing wrote", quiet)
	}
}

func TestScanAppended_RotationMidRunRescansFromTheStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	// Offset from before rotation is past EOF of the fresh file; the marked
	// line would be invisible if the scan trusted it.
	body := `{"level":"error","test_session":"run-7","message":"post-rotation test line"}
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, err := scanAppended(path, 5_000_000, "run-7", 3)
	if err != nil {
		t.Fatalf("scanAppended: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %v, want the line found after rotation reset the offset", hits)
	}
}

func TestScanAppended_MissingFileIsNotAProblem(t *testing.T) {
	hits, err := scanAppended(filepath.Join(t.TempDir(), "nope.log"), 0, "run-1", 3)
	if err != nil || len(hits) != 0 {
		t.Fatalf("scanAppended on a missing file = (%v, %v), want (nil, nil)", hits, err)
	}
}

func TestLiveLogCandidates_TakesTheAbsolutePathFromConfigYAMLPlusTheRepoDefault(t *testing.T) {
	root := t.TempDir()
	configured := filepath.Join(root, "logs", "live.log")
	cfg := "logging:\n  file: " + configured + "\n  max_size_mb: 5\n"
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	got := liveLogCandidates(root)
	want := []string{configured, filepath.Join(root, "bin", "watchdog.log")}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for i := range want {
		if !strings.EqualFold(got[i], want[i]) {
			t.Fatalf("candidates[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestLiveLogCandidates_RelativeConfigPathResolvesAgainstTheRepoRoot(t *testing.T) {
	root := t.TempDir()
	cfg := "logging:\n  file: bin/watchdog.log\n"
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	got := liveLogCandidates(root)
	if len(got) != 1 || !strings.EqualFold(got[0], filepath.Join(root, "bin", "watchdog.log")) {
		t.Fatalf("candidates = %v, want a single %q", got, filepath.Join(root, "bin", "watchdog.log"))
	}
}

func TestCheckLiveLogWrites_StaysQuietWhileOnlyTheLiveSupervisorAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	if err := os.WriteFile(path, []byte("{\"message\":\"before\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	before := []logSnapshot{{path: path, size: st.Size()}}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("{\"message\":\"singbox perf: cpu=0.4%\"}\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	if problems := checkLiveLogWrites(before, "run-9"); len(problems) != 0 {
		t.Fatalf("problems = %v, want none: the live supervisor's own lines are not pollution", problems)
	}
}

func TestCheckLiveLogWrites_NamesTheFileThatGrewAMarkedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	before := []logSnapshot{{path: path, size: -1}} // file did not exist yet
	body := "{\"test_session\":\"run-11\",\"message\":\"a test opened the live log\"}\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	problems := checkLiveLogWrites(before, "run-11")
	if len(problems) != 1 || !strings.Contains(problems[0], path) {
		t.Fatalf("problems = %v, want one entry naming %q", problems, path)
	}
}

// TestLiveLogTripwire_FiresOnARealLoggerWriteIntoAWatchedFile runs the exact
// chain TestMain runs — candidates from a config.yaml, snapshot, production
// logger write, scan — against a fake repo root, using the session id TestMain
// armed. It is the negative control the tripwire cannot get any other way: a
// true end-to-end run would have to write into the machine's real watchdog.log,
// which is the thing being prevented.
func TestLiveLogTripwire_FiresOnARealLoggerWriteIntoAWatchedFile(t *testing.T) {
	session := os.Getenv(logger.TestSessionEnv)
	if session == "" {
		t.Fatal("TestMain must set " + logger.TestSessionEnv + " before the tests run")
	}

	root := t.TempDir()
	watched := filepath.Join(root, "bin", "watchdog.log")
	cfg := "logging:\n  file: " + watched + "\n"
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(watched), 0o755); err != nil {
		t.Fatal(err)
	}

	before := snapshotLogs(liveLogCandidates(root))
	if len(before) == 0 {
		t.Fatal("no candidates to watch")
	}

	log, closer := logger.New(config.Logging{File: watched, MaxSizeMB: 1, MaxBackups: 1}, false)
	log.Error().Msg("runtime-alert[runtime.tun.tcp_plane]: written by a test, not by the supervisor")
	closer.Close()

	problems := checkLiveLogWrites(before, session)
	if len(problems) == 0 {
		t.Fatal("tripwire stayed silent while a logger wrote into a watched live log")
	}
	if !strings.Contains(problems[0], watched) {
		t.Fatalf("problem = %q, want it to name %q", problems[0], watched)
	}
}
