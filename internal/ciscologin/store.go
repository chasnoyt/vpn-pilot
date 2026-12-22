package ciscologin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A store is one directory per VPN account. Nothing in it is tracked by the
// repository; the layout is the one the earlier PowerShell tools wrote, so an
// existing directory works as is:
//
//	config.json         settings (host, username, ...), plain JSON
//	pwd.dpapi           current password        } hex of a DPAPI (CurrentUser) blob over
//	pwd.dpapi.pending   candidate being changed } the UTF-16 text — the format PowerShell's
//	totp.dpapi          TOTP secret (base32)    } ConvertFrom-SecureString writes
//	totp.json           {Digits, Period, Algorithm}
//	login-state.json    account guard counters and rotation bookkeeping
//	login-last.log      sanitized transcript of the last attempt
const (
	fileSettings = "config.json"
	filePassword = "pwd.dpapi"
	filePending  = "pwd.dpapi.pending"
	fileTOTP     = "totp.dpapi"
	fileTOTPMeta = "totp.json"
	fileState    = "login-state.json"
	fileLog      = "login-last.log"
	fileLock     = "login.lock"
)

// Account guard: the same limits the PowerShell tool held (B177). They protect
// the account from lockout; pacing of retries belongs to the supervisor. A
// start whose login the gateway accepted, with only the tunnel failing, is
// taken back from Starts (tunnelOnlyFailure in connect.go).
const (
	maxStarts      = 4
	startsWindow   = 20 * time.Minute
	maxAuthFail    = 3
	authFailWindow = 30 * time.Minute
	lockStaleAfter = 6 * time.Minute
)

// Store is the directory of one account.
type Store struct{ Dir string }

// DefaultStoreDir is where a store lives when --store is not given.
func DefaultStoreDir() string {
	if v := os.Getenv("VPN_PILOT_CISCO_STORE"); v != "" {
		return v
	}
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = "."
	}
	return filepath.Join(base, "vpn-pilot", "cisco-login")
}

// Settings is config.json. Keys are matched case-insensitively.
type Settings struct {
	Username string `json:"username"`
	Group    string `json:"group,omitempty"`
	Host     string `json:"host"`
	VpnCli   string `json:"vpncli,omitempty"`
	// OnPasswordChange: "generate" (default) answers the gateway's
	// password-change form with a random password; "stop" leaves it to a person.
	OnPasswordChange string `json:"on_password_change,omitempty"`
	PasswordLength   int    `json:"password_length,omitempty"`
	// Notify: "dialog" (default) shows a message box after an automatic
	// password change; "none" only logs it.
	Notify string `json:"notify,omitempty"`
	// ClockURL: where the TOTP clock is read from (HTTP Date). Default
	// https://<host>/; "local" trusts the local clock.
	ClockURL string `json:"clock_url,omitempty"`
	// Prompts: extra lower-case regex alternatives per catalog key.
	Prompts map[string][]string `json:"prompts,omitempty"`
}

func (s Settings) passwordLength() int {
	if s.PasswordLength <= 0 {
		return defaultPasswordLength
	}
	return s.PasswordLength
}

func (s Settings) generates() bool { return !strings.EqualFold(s.OnPasswordChange, "stop") }

// vpncliPath is the configured tool, or the first standard install found.
func (s Settings) vpncliPath() string {
	if s.VpnCli != "" {
		return s.VpnCli
	}
	for _, root := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles")} {
		if root == "" {
			continue
		}
		for _, dir := range []string{`Cisco\Cisco Secure Client`, `Cisco\Cisco AnyConnect Secure Mobility Client`} {
			p := filepath.Join(root, dir, "vpncli.exe")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return "vpncli.exe"
}

type totpMeta struct {
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
	Algorithm string `json:"algorithm,omitempty"`
}

// State is login-state.json.
type State struct {
	Starts         []int64 `json:"starts"`
	AuthFail       []int64 `json:"authfail"`
	TryPendingNext bool    `json:"try_pending_next,omitempty"`
	SkewSec        int64   `json:"skew_sec,omitempty"`
	RotatedAt      int64   `json:"rotated_at,omitempty"`
	RotationSeen   bool    `json:"rotation_seen,omitempty"`
	LastOutcome    string  `json:"last_outcome,omitempty"`
	LastReason     string  `json:"last_reason,omitempty"`
	LastAt         int64   `json:"last_at,omitempty"`
}

func (s *State) prune(now time.Time) {
	keep := func(in []int64, window time.Duration) []int64 {
		out := in[:0:0]
		for _, t := range in {
			if t > 0 && now.Sub(time.Unix(t, 0)) < window {
				out = append(out, t)
			}
		}
		return out
	}
	s.Starts = keep(s.Starts, startsWindow)
	s.AuthFail = keep(s.AuthFail, authFailWindow)
}

// forgiveStart removes one start recorded at the given second; it reports
// whether there was one (a start older than the window is already gone).
func (s *State) forgiveStart(at int64) bool {
	for i, t := range s.Starts {
		if t == at {
			s.Starts = append(s.Starts[:i:i], s.Starts[i+1:]...)
			return true
		}
	}
	return false
}

func (st *Store) path(name string) string { return filepath.Join(st.Dir, name) }

func (st *Store) has(name string) bool {
	fi, err := os.Stat(st.path(name))
	return err == nil && !fi.IsDir()
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}), v)
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Settings loads and checks config.json.
func (st *Store) Settings() (Settings, error) {
	var s Settings
	if err := readJSON(st.path(fileSettings), &s); err != nil {
		return s, fmt.Errorf("store %s: %s: %w (run `cisco-login init`)", st.Dir, fileSettings, err)
	}
	if s.Host == "" || s.Username == "" {
		return s, fmt.Errorf("store %s: %s needs host and username", st.Dir, fileSettings)
	}
	if _, err := compilePatterns(s.Prompts); err != nil {
		return s, fmt.Errorf("store %s: %s: %w", st.Dir, fileSettings, err)
	}
	return s, nil
}

func (st *Store) readSecret(name string) (string, error) {
	b, err := os.ReadFile(st.path(name))
	if err != nil {
		return "", err
	}
	return unprotect(string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})))
}

func (st *Store) writeSecret(name, plain string) error {
	text, err := protect(plain)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(st.path(name), []byte(text+"\r\n")); err != nil {
		return err
	}
	back, err := st.readSecret(name)
	if err != nil || back != plain {
		return fmt.Errorf("%s: written secret does not read back (%v)", name, err)
	}
	return nil
}

// PromotePending makes the pending password the current one; the previous
// current stays next to it as pwd.dpapi.bak-<time>.
func (st *Store) PromotePending(now time.Time) error {
	if !st.has(filePending) {
		return errors.New("no pending password")
	}
	if st.has(filePassword) {
		old, err := os.ReadFile(st.path(filePassword))
		if err != nil {
			return err
		}
		bak := st.path(filePassword + ".bak-" + now.Format("2006-01-02_150405"))
		if err := os.WriteFile(bak, old, 0o600); err != nil {
			return err
		}
	}
	return os.Rename(st.path(filePending), st.path(filePassword))
}

// TOTP returns the second-factor key and its parameters; ok is false when the
// store holds none.
func (st *Store) TOTP() (key []byte, meta totpMeta, ok bool, err error) {
	meta = totpMeta{Digits: 6, Period: 30}
	if !st.has(fileTOTP) {
		return nil, meta, false, nil
	}
	secret, err := st.readSecret(fileTOTP)
	if err != nil {
		return nil, meta, false, fmt.Errorf("%s: %w", fileTOTP, err)
	}
	if key, err = DecodeTOTPSecret(secret); err != nil {
		return nil, meta, false, fmt.Errorf("%s: %w", fileTOTP, err)
	}
	if st.has(fileTOTPMeta) {
		var m totpMeta
		if readJSON(st.path(fileTOTPMeta), &m) == nil {
			if m.Digits > 0 {
				meta.Digits = m.Digits
			}
			if m.Period > 0 {
				meta.Period = m.Period
			}
			meta.Algorithm = m.Algorithm
		}
	}
	return key, meta, true, nil
}

// LoadState reads the guard state; a missing or broken file is an empty state.
func (st *Store) LoadState() State {
	var s State
	_ = readJSON(st.path(fileState), &s)
	return s
}

func (st *Store) SaveState(s State) error {
	if s.Starts == nil {
		s.Starts = []int64{}
	}
	if s.AuthFail == nil {
		s.AuthFail = []int64{}
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(st.path(fileState), b)
}

func (st *Store) WriteLog(lines []string) {
	_ = writeFileAtomic(st.path(fileLog), []byte(strings.Join(lines, "\r\n")+"\r\n"))
}

// locked reports whether another attempt holds the store right now.
func (st *Store) locked() bool {
	fi, err := os.Stat(st.path(fileLock))
	return err == nil && time.Since(fi.ModTime()) < lockStaleAfter
}

// Lock takes the one-attempt-at-a-time lock. A lock older than lockStaleAfter
// belongs to a dead process and is replaced.
func (st *Store) Lock() (func(), error) {
	p := st.path(fileLock)
	for try := 0; try < 2; try++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(strconv.Itoa(os.Getpid()))
			_ = f.Close()
			return func() { _ = os.Remove(p) }, nil
		}
		if !st.locked() {
			_ = os.Remove(p)
			continue
		}
		break
	}
	return nil, errors.New("another login attempt is running")
}
