// Package journal persists watchdog OS mutations to an append-only JSONL
// file so a later process (pre-start sweep or `watchdog recover`) can undo
// what a crashed session never released (B26).
//
// Model: every reversible mutation appends an acquire-record at mutation
// time and a matching release-record at undo time. A crash leaves acquire
// records without their release counterpart; ReadUnmatched folds the file
// and returns exactly those. Records are fsynced one by one — mutations are
// rare (adapter disables), so durability beats throughput here.
package journal

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Ops. The pairing table drives ReadUnmatched folding.
const (
	OpAdapterDisable = "adapter_disable"
	OpAdapterEnable  = "adapter_enable"
)

// releaseOpFor maps an acquire op to the op that neutralises it.
var releaseOpFor = map[string]string{
	OpAdapterDisable: OpAdapterEnable,
}

// Record is one journal line. Key identifies the mutated object (adapter
// alias); Data carries op-specific extras for diagnostics.
type Record struct {
	Schema int               `json:"schema"`
	TS     time.Time         `json:"ts"`
	PID    int               `json:"pid"`
	Op     string            `json:"op"`
	Key    string            `json:"key"`
	Data   map[string]string `json:"data,omitempty"`
}

// Journal is a concurrency-safe append-only writer. The zero value is not
// usable — construct with New. A Journal with empty path is a no-op (callers
// stay nil-safe without branching).
type Journal struct {
	mu   sync.Mutex
	path string
}

// New returns a Journal writing to path. Empty path → no-op journal.
func New(path string) *Journal {
	return &Journal{path: path}
}

// DefaultPath returns <exe-dir>/journal.jsonl — the same next-to-exe
// convention as the guards' lock files. "" when the executable path is
// unavailable (the resulting Journal degrades to a no-op).
func DefaultPath() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), "journal.jsonl")
}

// Path returns the backing file path ("" for a no-op journal).
func (j *Journal) Path() string {
	if j == nil {
		return ""
	}
	return j.path
}

// Append writes one record and fsyncs. Nil-safe and no-op-safe; the error
// is returned for logging but callers must not block their mutation on it —
// the journal is a recovery aid, not a transaction log.
func (j *Journal) Append(op, key string, data map[string]string) error {
	if j == nil || j.path == "" {
		return nil
	}
	rec := Record{Schema: 1, TS: time.Now(), PID: os.Getpid(), Op: op, Key: key, Data: data}
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("journal marshal: %w", err)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o644)
	if err != nil {
		return fmt.Errorf("journal open: %w", err)
	}
	defer f.Close()
	// An interrupted write may have left a partial line. Separate it
	// from this record so the reader can skip just the damaged line.
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("journal stat: %w", err)
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
			return fmt.Errorf("journal tail: %w", err)
		}
		if last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("journal write: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("journal sync: %w", err)
	}
	return nil
}

// Reset truncates the journal after a successful recovery sweep. Nil-safe.
func (j *Journal) Reset() error {
	if j == nil || j.path == "" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, err := os.Stat(j.path); os.IsNotExist(err) {
		return nil
	}
	return os.Truncate(j.path, 0)
}

// ReadUnmatched parses the journal at path and returns acquire records whose
// release counterpart never arrived, in file order. A missing file is an
// empty journal. Unparseable lines (the crash may have cut the final line
// mid-write) are skipped — recovery must never fail on a torn tail.
func ReadUnmatched(path string) ([]Record, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("journal open: %w", err)
	}
	defer f.Close()

	// pending[op+key] holds the latest unreleased acquire for that pair.
	type slot struct {
		rec   Record
		index int
	}
	pending := map[string]slot{}
	// reverse lookup: release op + key → acquire op key in pending.
	acquireFor := map[string]string{}
	for acq, rel := range releaseOpFor {
		acquireFor[rel] = acq
	}

	idx := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			continue // torn or foreign line — recovery stays best-effort
		}
		if _, isAcquire := releaseOpFor[rec.Op]; isAcquire {
			pending[rec.Op+"\x00"+rec.Key] = slot{rec: rec, index: idx}
			idx++
			continue
		}
		if acq, isRelease := acquireFor[rec.Op]; isRelease {
			delete(pending, acq+"\x00"+rec.Key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("journal scan: %w", err)
	}

	slots := make([]slot, 0, len(pending))
	for _, s := range pending {
		slots = append(slots, s)
	}
	// Restore file order for a deterministic recovery sequence.
	sort.Slice(slots, func(i, k int) bool { return slots[i].index < slots[k].index })
	out := make([]Record, 0, len(slots))
	for _, s := range slots {
		out = append(out, s.rec)
	}
	return out, nil
}
