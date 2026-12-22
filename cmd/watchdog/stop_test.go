package main

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// fakeStop builds a stopDeps whose seams are driven by the closures/state
// the test sets up. sleep is a no-op so polling loops spin without delay.
func fakeStop(find func(context.Context) ([]int, error), send func(int) error, aliveAfter map[int]int) (stopDeps, *bytes.Buffer) {
	calls := map[int]int{}
	var buf bytes.Buffer
	d := stopDeps{
		findPIDs:  find,
		sendBreak: send,
		alive: func(_ context.Context, pid int) (bool, error) {
			// Report alive for the first aliveAfter[pid] checks, then dead.
			n := calls[pid]
			calls[pid] = n + 1
			return n < aliveAfter[pid], nil
		},
		sleep: func(context.Context, time.Duration) {},
		out:   &buf,
	}
	return d, &buf
}

func TestRunStop_NoTargets(t *testing.T) {
	d, buf := fakeStop(
		func(context.Context) ([]int, error) { return nil, nil },
		func(int) error { return nil },
		nil,
	)
	if err := runStop(stopArgs{timeout: time.Second}, d); err != nil {
		t.Fatalf("runStop = %v, want nil", err)
	}
	if got := buf.String(); got == "" || !bytes.Contains(buf.Bytes(), []byte("no other watchdog")) {
		t.Errorf("output = %q, want a 'no other watchdog' notice", got)
	}
}

func TestRunStop_GracefulExit(t *testing.T) {
	var sent []int
	d, buf := fakeStop(
		func(context.Context) ([]int, error) { return []int{4242}, nil },
		func(pid int) error { sent = append(sent, pid); return nil },
		map[int]int{4242: 2}, // alive twice, then gone
	)
	if err := runStop(stopArgs{timeout: time.Second}, d); err != nil {
		t.Fatalf("runStop = %v, want nil", err)
	}
	if !reflect.DeepEqual(sent, []int{4242}) {
		t.Errorf("sendBreak targets = %v, want [4242]", sent)
	}
	if !bytes.Contains(buf.Bytes(), []byte("exited gracefully")) {
		t.Errorf("output = %q, want 'exited gracefully'", buf.String())
	}
}

func TestRunStop_SendBreakFails(t *testing.T) {
	d, _ := fakeStop(
		func(context.Context) ([]int, error) { return []int{7}, nil },
		func(int) error { return errors.New("AttachConsole denied") },
		nil,
	)
	err := runStop(stopArgs{timeout: 10 * time.Millisecond}, d)
	if err == nil {
		t.Fatal("runStop = nil, want error when CTRL_BREAK fails")
	}
}

func TestRunStop_SurvivesTimeout(t *testing.T) {
	// Target never dies → the only exit from waitGone is the deadline.
	// alive is always-true so the result can't depend on spin speed.
	d := stopDeps{
		findPIDs:  func(context.Context) ([]int, error) { return []int{99}, nil },
		sendBreak: func(int) error { return nil },
		alive:     func(context.Context, int) (bool, error) { return true, nil },
		sleep:     func(context.Context, time.Duration) {},
		out:       &bytes.Buffer{},
	}
	err := runStop(stopArgs{timeout: 5 * time.Millisecond}, d)
	if err == nil {
		t.Fatal("runStop = nil, want error when target survives timeout")
	}
}

func TestRunStop_ExplicitPIDListBypassesFind(t *testing.T) {
	findCalled := false
	var sent []int
	d, _ := fakeStop(
		func(context.Context) ([]int, error) { findCalled = true; return []int{1, 2, 3}, nil },
		func(pid int) error { sent = append(sent, pid); return nil },
		map[int]int{11: 0, 22: 0}, // both already gone
	)
	if err := runStop(stopArgs{pidCSV: "11, 22", timeout: time.Second}, d); err != nil {
		t.Fatalf("runStop = %v, want nil", err)
	}
	if findCalled {
		t.Error("findPIDs called despite explicit --pid list")
	}
	if !reflect.DeepEqual(sent, []int{11, 22}) {
		t.Errorf("sendBreak targets = %v, want [11 22]", sent)
	}
}

func TestRunStop_FindError(t *testing.T) {
	d, _ := fakeStop(
		func(context.Context) ([]int, error) { return nil, errors.New("toolhelp boom") },
		func(int) error { return nil },
		nil,
	)
	if err := runStop(stopArgs{timeout: time.Second}, d); err == nil {
		t.Fatal("runStop = nil, want error when findPIDs fails")
	}
}

func TestParsePIDList(t *testing.T) {
	got, err := parsePIDList(" 10, 20 ,30,")
	if err != nil {
		t.Fatalf("parsePIDList err = %v", err)
	}
	if !reflect.DeepEqual(got, []int{10, 20, 30}) {
		t.Errorf("parsePIDList = %v, want [10 20 30]", got)
	}
	if _, err := parsePIDList("12,abc"); err == nil {
		t.Error("parsePIDList(abc) = nil err, want error")
	}
	if _, err := parsePIDList("0"); err == nil {
		t.Error("parsePIDList(0) = nil err, want error")
	}
}
