//go:build !windows

package ciscologin

import (
	"errors"
	"syscall"
)

// Stubs: the tool drives a Windows client. They keep vet and editors working
// on other systems.

var errWindowsOnly = errors.New("cisco-login runs on Windows only")

func protect(string) (string, error)     { return "", errWindowsOnly }
func unprotect(string) (string, error)   { return "", errWindowsOnly }
func decodeANSI(b []byte) string         { return string(b) }
func runningByName(...string) bool       { return false }
func terminateByName(...string) int      { return 0 }
func hiddenProc() *syscall.SysProcAttr   { return nil }
func detachedProc() *syscall.SysProcAttr { return nil }
func interactiveSession() bool           { return false }
func messageBox(string, string)          {}
func readHidden(string) (string, error)  { return "", errWindowsOnly }
func setClipboard(string) error          { return errWindowsOnly }
