package singleton

import (
	"context"
	"errors"
	"os"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestNormalizeName(t *testing.T) {
	cases := map[string]string{
		"watchdog":      "watchdog",
		"watchdog.exe":  "watchdog",
		"Watchdog.EXE":  "watchdog",
		"  sing-box  ":  "sing-box",
		"sing-box.EXE":  "sing-box",
		"":              "",
	}
	for in, want := range cases {
		if got := normalizeName(in); got != want {
			t.Errorf("normalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIntersect(t *testing.T) {
	cases := []struct {
		a, b, want []int
	}{
		{[]int{1, 2, 3}, []int{2, 3, 4}, []int{2, 3}},
		{[]int{1, 2}, []int{3, 4}, []int{}},
		{[]int{}, []int{1}, nil},
		{[]int{5, 5, 6}, []int{5}, []int{5, 5}},
	}
	for _, tc := range cases {
		got := intersect(tc.a, tc.b)
		want := tc.want
		if got == nil {
			got = []int{}
		}
		if want == nil {
			want = []int{}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("intersect(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// stub captures runtime calls so tests can assert the kill sequence.
type stub struct {
	mu          sync.Mutex
	enumerate   map[string][][]int // by name → successive returns (each call advances)
	enumerateI  map[string]int     // index per name
	killed      []killCall
	killErrs    map[int]error
	enumErr     error
	logs        []string
	slept       []time.Duration
}

type killCall struct {
	pid   int
	force bool
}

func newStub() *stub {
	return &stub{
		enumerate:  map[string][][]int{},
		enumerateI: map[string]int{},
		killErrs:   map[int]error{},
	}
}

func (s *stub) setEnum(name string, returns ...[]int) {
	s.enumerate[normalizeName(name)] = returns
}

func (s *stub) enumF(_ context.Context, name string) ([]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enumErr != nil {
		return nil, s.enumErr
	}
	key := normalizeName(name)
	seq := s.enumerate[key]
	if len(seq) == 0 {
		return nil, nil
	}
	idx := s.enumerateI[key]
	if idx >= len(seq) {
		idx = len(seq) - 1 // sticky last
	}
	out := append([]int(nil), seq[idx]...)
	s.enumerateI[key] = idx + 1
	return out, nil
}

func (s *stub) killF(_ context.Context, pid int, force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.killed = append(s.killed, killCall{pid: pid, force: force})
	return s.killErrs[pid]
}

func (s *stub) sleepF(_ context.Context, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slept = append(s.slept, d)
}

func (s *stub) logFn(level, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, level+": "+msg)
}

func (s *stub) runner() runner {
	return runner{enumerateF: s.enumF, taskkillF: s.killF, sleepF: s.sleepF}
}

func TestKill_NoOlderInstances_StillSweepsSingBoxOrphans(t *testing.T) {
	self := os.Getpid()
	s := newStub()
	s.setEnum("watchdog", []int{self}) // only self
	s.setEnum("sing-box", []int{9999})

	s.runner().kill(context.Background(), s.logFn)

	if len(s.killed) != 1 || s.killed[0].pid != 9999 || !s.killed[0].force {
		t.Fatalf("kill ops = %v, want one forced kill of sing-box 9999", s.killed)
	}
	if len(s.slept) != 1 || s.slept[0] != orphanSingBoxWait {
		t.Errorf("sleeps = %v, want exactly orphanSingBoxWait after sing-box kill", s.slept)
	}
}

func TestKill_GracefulSucceeds_NoForce(t *testing.T) {
	self := os.Getpid()
	s := newStub()
	// First enumerate: old watchdog 100 alive. Second: gone. Sing-box: none.
	s.setEnum("watchdog", []int{self, 100}, []int{self})
	s.setEnum("sing-box")

	s.runner().kill(context.Background(), s.logFn)

	wantKills := []killCall{{pid: 100, force: false}}
	if !reflect.DeepEqual(s.killed, wantKills) {
		t.Errorf("kill ops = %v, want %v (only graceful, no force)", s.killed, wantKills)
	}
	if len(s.slept) != 1 || s.slept[0] != gracefulWait {
		t.Errorf("sleeps = %v, want one gracefulWait", s.slept)
	}
}

func TestKill_GracefulSurvivors_GetForce(t *testing.T) {
	self := os.Getpid()
	s := newStub()
	// 100 and 200 both alive; after gracefulWait, 100 dies, 200 survives.
	s.setEnum("watchdog", []int{self, 100, 200}, []int{self, 200})
	s.setEnum("sing-box", []int{777})

	s.runner().kill(context.Background(), s.logFn)

	wantKills := []killCall{
		{pid: 100, force: false},
		{pid: 200, force: false},
		{pid: 200, force: true}, // survivor forced
		{pid: 777, force: true}, // sing-box always forced
	}
	if !reflect.DeepEqual(sortKills(s.killed), sortKills(wantKills)) {
		t.Errorf("kill ops = %v, want %v", s.killed, wantKills)
	}
}

func sortKills(ks []killCall) []killCall {
	out := append([]killCall(nil), ks...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].pid != out[j].pid {
			return out[i].pid < out[j].pid
		}
		return !out[i].force && out[j].force
	})
	return out
}

func TestKill_EnumerateErrorDoesNotPanic(t *testing.T) {
	s := newStub()
	s.enumErr = errors.New("snapshot failed")
	s.runner().kill(context.Background(), s.logFn)
	if len(s.killed) != 0 {
		t.Errorf("killed on enum error = %v, want none", s.killed)
	}
	var sawWarn bool
	for _, l := range s.logs {
		if l[:4] == "warn" {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Errorf("expected at least one warn log; got %v", s.logs)
	}
}

func TestKill_SelfNotInTargets(t *testing.T) {
	self := os.Getpid()
	s := newStub()
	// Only self alive — nothing to kill.
	s.setEnum("watchdog", []int{self})
	s.setEnum("sing-box")
	s.runner().kill(context.Background(), s.logFn)
	if len(s.killed) != 0 {
		t.Errorf("killed self = %v, want none", s.killed)
	}
}
