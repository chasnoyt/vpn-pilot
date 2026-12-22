//go:build windows

package svctrust

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	aceTypeAccessAllowed = 0x00 // ACCESS_ALLOWED_ACE_TYPE
	aceFlagInheritOnly   = 0x08 // INHERIT_ONLY_ACE
)

// readSecurity returns the owner and the allow ACEs of path's DACL.
func readSecurity(path string) (SecurityInfo, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return SecurityInfo{}, err
	}
	var info SecurityInfo
	if owner, _, err := sd.Owner(); err == nil && owner != nil {
		info.Owner = owner.String()
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return SecurityInfo{}, fmt.Errorf("read DACL: %w", err)
	}
	if dacl == nil {
		info.NullDACL = true
		return info, nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return SecurityInfo{}, fmt.Errorf("read ACE %d: %w", i, err)
		}
		if ace.Header.AceType != aceTypeAccessAllowed {
			// Deny ACEs are ignored on purpose (conservative); object and
			// callback ACE types do not occur on NTFS file objects.
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		info.ACEs = append(info.ACEs, ACE{
			SID:         sid.String(),
			Mask:        uint32(ace.Mask),
			InheritOnly: ace.Header.AceFlags&aceFlagInheritOnly != 0,
		})
	}
	return info, nil
}

// lookupAccount renders a SID as DOMAIN\name when the name resolves.
func lookupAccount(s string) string {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return s
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil || account == "" {
		return s
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}

// RunningAsLocalSystem reports whether this process runs as NT
// AUTHORITY\SYSTEM — the NSSM service account, and the only context in which
// the watchdog refuses an untrusted install at startup.
func RunningAsLocalSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return false
	}
	return user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}
