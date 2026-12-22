//go:build !windows

package singleton

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("singleton: process enumeration only supported on windows")

func nativeEnumerate(_ context.Context, _ string) ([]int, error) { return nil, errUnsupported }

func nativeTaskkill(_ context.Context, _ int, _ bool) error { return errUnsupported }
