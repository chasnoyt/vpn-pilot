package ciscologin

import (
	"fmt"
	"regexp"
	"strings"
)

type promptKind int

const (
	promptUnknown promptKind = iota
	promptGroup
	promptUser
	promptPassword
	promptSecond
	promptNew
	promptVerify
	promptYesNo
)

// Patterns is the catalog the driver reads the gateway's wording with. Label
// patterns match the lower-cased prompt label, line patterns the lower-cased
// output line. The defaults cover the Russian and English catalogs of Cisco
// Secure Client; an installation extends them through "prompts" in config.json
// (extra lower-case alternatives per key) instead of patching code.
type Patterns struct {
	Group, User, Password, Second, New, Verify, YesNo *regexp.Regexp
	Connected, Connecting, AuthError, UIConflict      *regexp.Regexp
}

var defaultPatternSources = map[string]string{
	"group":       `групп|group`,
	"user":        `имя пользователя|username|user name|логин|login`,
	"password":    `парол|password`,
	"second":      `втор\p{L}*\s+парол|second\p{L}*\s+password|ответ|answer|код|code|otp|token|totp|2fa|одноразов`,
	"new":         `нов\p{L}*\s+парол|new\s+password`,
	"verify":      `подтвер|провер|повтор|verify|confirm|re-?enter|again|ещ[её] раз`,
	"yesno":       `y/n|accept|принять|принима|соглас`,
	"connected":   `state: (подключено|connected)\s*$`,
	"connecting":  `state: (выполняется подключение|подключение|connecting|reconnecting)|establish|установ\p{L}*\s+(vpn|сеанс|подключ|туннел|связ)`,
	"auth_error":  `login failed|authentication failed|ошибк\p{L}*\s+(входа|аутентификац)|не удалось выполнить вход|invalid credentials|неверн|passwords do not match|не соответств|does not meet|password change failed`,
	"ui_conflict": `другой экземпляр|another instance|функция подключения недоступна|connect capability is unavailable`,
}

// compilePatterns builds the catalog: the defaults plus the installation's
// extra alternatives. An unknown key or a broken expression is a config error.
func compilePatterns(extra map[string][]string) (Patterns, error) {
	for k := range extra {
		if _, ok := defaultPatternSources[k]; !ok {
			return Patterns{}, fmt.Errorf("prompts: unknown key %q", k)
		}
	}
	var firstErr error
	get := func(key string) *regexp.Regexp {
		src := defaultPatternSources[key]
		for _, e := range extra[key] {
			if e = strings.TrimSpace(e); e != "" {
				src += "|" + e
			}
		}
		re, err := regexp.Compile(src)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("prompts.%s: %w", key, err)
		}
		return re
	}
	p := Patterns{
		Group: get("group"), User: get("user"), Password: get("password"), Second: get("second"),
		New: get("new"), Verify: get("verify"), YesNo: get("yesno"),
		Connected: get("connected"), Connecting: get("connecting"),
		AuthError: get("auth_error"), UIConflict: get("ui_conflict"),
	}
	return p, firstErr
}

// classify names what a prompt label asks for. Order matters: the specific
// kinds are tried before the bare "password".
func (p Patterns) classify(label string) promptKind {
	l := strings.ToLower(strings.TrimSpace(label))
	switch {
	case p.YesNo.MatchString(l):
		return promptYesNo
	case p.User.MatchString(l):
		return promptUser
	case p.New.MatchString(l):
		return promptNew
	case p.Verify.MatchString(l) && p.Password.MatchString(l):
		return promptVerify
	case p.Second.MatchString(l):
		return promptSecond
	case p.Password.MatchString(l):
		return promptPassword
	case p.Group.MatchString(l):
		return promptGroup
	}
	return promptUnknown
}

var (
	// promptRe: an unterminated output line "<label>: [default] " is a prompt.
	promptRe = regexp.MustCompile(`^\s*(.{1,120}?)\s*:\s*(\[[^\]]*\])?\s*$`)
	// cmdPromptRe: vpncli's own command prompt, printed in front of anything.
	cmdPromptRe = regexp.MustCompile(`^(\s*VPN>\s*)+`)
)

func stripCmdPrompt(s string) string { return cmdPromptRe.ReplaceAllString(s, "") }

// parsePrompt returns the label of an unterminated line vpncli waits behind.
func parsePrompt(tail string) (string, bool) {
	if strings.HasPrefix(strings.TrimLeft(tail, " \t\r"), ">>") {
		return "", false
	}
	m := promptRe.FindStringSubmatch(tail)
	if m == nil {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
}
