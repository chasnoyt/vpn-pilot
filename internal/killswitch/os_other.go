//go:build !windows

package killswitch

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("killswitch: Windows Firewall only")

func runNetsh(context.Context, []string) (int, string, error) { return -1, "", errUnsupported }

func listInstalled() ([]Installed, error) { return nil, errUnsupported }
