package journal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tempJournal(t *testing.T) (*Journal, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	return New(path), path
}

func TestAppendAndReadUnmatched(t *testing.T) {
	j, path := tempJournal(t)

	if err := j.Append(OpAdapterDisable, "Karing TUN Network Adapter", map[string]string{"by": "wintunguard"}); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(OpAdapterDisable, "v2rayN TUN", nil); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(OpAdapterEnable, "v2rayN TUN", nil); err != nil {
		t.Fatal(err)
	}

	got, err := ReadUnmatched(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("unmatched = %+v, want 1 record", got)
	}
	if got[0].Key != "Karing TUN Network Adapter" || got[0].Op != OpAdapterDisable {
		t.Fatalf("unexpected record: %+v", got[0])
	}
	if got[0].Data["by"] != "wintunguard" {
		t.Fatalf("data lost: %+v", got[0].Data)
	}
}

func TestReadUnmatchedPreservesFileOrder(t *testing.T) {
	j, path := tempJournal(t)
	for _, key := range []string{"c-adapter", "a-adapter", "b-adapter"} {
		if err := j.Append(OpAdapterDisable, key, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ReadUnmatched(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"c-adapter", "a-adapter", "b-adapter"}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].Key != w {
			t.Errorf("order[%d] = %q, want %q", i, got[i].Key, w)
		}
	}
}

func TestAppendAfterTornTail(t *testing.T) {
	j, path := tempJournal(t)
	if err := os.WriteFile(path, []byte(`{"schema":1,"op":"adapter_dis`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(OpAdapterDisable, "adapter", nil); err != nil {
		t.Fatal(err)
	}
	got, err := ReadUnmatched(path)
	if err != nil || len(got) != 1 || got[0].Key != "adapter" {
		t.Fatalf("record after torn tail lost: %v, err=%v", got, err)
	}
}

func TestReadUnmatchedToleratesTornTail(t *testing.T) {
	j, path := tempJournal(t)
	if err := j.Append(OpAdapterDisable, "stuck-adapter", nil); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash mid-write: a torn, unterminated JSON fragment.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"schema":1,"op":"adapter_dis`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	got, err := ReadUnmatched(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Key != "stuck-adapter" {
		t.Fatalf("torn tail must not break parsing: %+v", got)
	}
}

func TestReadUnmatchedMissingFileIsEmpty(t *testing.T) {
	got, err := ReadUnmatched(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("want empty, got %+v", got)
	}
}

func TestReAcquireAfterReleaseIsUnmatched(t *testing.T) {
	j, path := tempJournal(t)
	for _, op := range []string{OpAdapterDisable, OpAdapterEnable, OpAdapterDisable} {
		if err := j.Append(op, "karing", nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ReadUnmatched(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Key != "karing" {
		t.Fatalf("disable→enable→disable must leave one unmatched, got %+v", got)
	}
}

func TestResetTruncates(t *testing.T) {
	j, path := tempJournal(t)
	if err := j.Append(OpAdapterDisable, "x", nil); err != nil {
		t.Fatal(err)
	}
	if err := j.Reset(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("journal not truncated: %q", string(data))
	}
	got, err := ReadUnmatched(path)
	if err != nil || len(got) != 0 {
		t.Fatalf("after reset: %+v, %v", got, err)
	}
}

func TestNilAndNoopJournalSafe(t *testing.T) {
	var nilJ *Journal
	if err := nilJ.Append(OpAdapterDisable, "x", nil); err != nil {
		t.Fatal(err)
	}
	if err := nilJ.Reset(); err != nil {
		t.Fatal(err)
	}
	noop := New("")
	if err := noop.Append(OpAdapterDisable, "x", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadUnmatched(""); err != nil || len(got) != 0 {
		t.Fatalf("empty path: %+v, %v", got, err)
	}
}

func TestAppendIsJSONL(t *testing.T) {
	j, path := tempJournal(t)
	if err := j.Append(OpAdapterDisable, "a", nil); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(OpAdapterEnable, "a", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 JSONL lines, got %d: %q", len(lines), string(data))
	}
}
