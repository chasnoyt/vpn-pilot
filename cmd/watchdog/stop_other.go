//go:build !windows

package main

import (
	"context"
	"errors"
)

var errStopUnsupported = errors.New("stop: only supported on windows")

func nativeSendCtrlBreak(_ int) error { return errStopUnsupported }

func defaultFindPIDs(_ context.Context) ([]int, error) { return nil, errStopUnsupported }

func defaultAlive(_ context.Context, _ int) (bool, error) { return false, errStopUnsupported }
