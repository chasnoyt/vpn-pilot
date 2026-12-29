package config

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/i18n"
)

// Error is a user-facing config error with separate "What", "Why", and
// "How to fix" sections plus an anchor into USERGUIDE.md. The Error()
// method returns a single-line summary so existing callers (loggers,
// fmt.Println) keep working. FormatMultiline returns the full localized
// message used in the crash log and TUI alerts.
type Error struct {
	Code      string
	What      string
	Why       string
	HowToFix  []string
	DocAnchor string
	Cause     error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.What, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.What)
}

func (e *Error) Unwrap() error { return e.Cause }

// FormatMultiline returns a three-section message ready for the crash log
// or a TUI alert.
func (e *Error) FormatMultiline() string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[%s]\n", e.Code)
	fmt.Fprintf(&b, i18n.Text("Что:    %s\n", "What: %s\n"), e.What)
	if e.Why != "" {
		fmt.Fprintf(&b, i18n.Text("Почему: %s\n", "Why: %s\n"), e.Why)
	}
	if e.Cause != nil {
		fmt.Fprintf(&b, i18n.Text("Деталь: %v\n", "Details: %v\n"), e.Cause)
	}
	if len(e.HowToFix) > 0 {
		b.WriteString(i18n.Text("Как исправить:\n", "How to fix:\n"))
		for i, step := range e.HowToFix {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
		}
	}
	if e.DocAnchor != "" {
		fmt.Fprintf(&b, i18n.Text("Подробнее: USERGUIDE.md#%s\n", "See USERGUIDE.md#%s\n"), e.DocAnchor)
	}
	return strings.TrimRight(b.String(), "\n")
}

// AsError unwraps an *Error from any error chain. Returns nil if the chain
// does not contain a *Error.
func AsError(err error) *Error {
	for cur := err; cur != nil; {
		if ce, ok := cur.(*Error); ok {
			return ce
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := cur.(unwrapper)
		if !ok {
			return nil
		}
		cur = u.Unwrap()
	}
	return nil
}

func errSingboxPathRequired() *Error {
	return &Error{
		Code: "singbox.path_required",
		What: i18n.Text("не задан путь к sing-box.exe (singbox.path)", "the path to sing-box.exe is missing (singbox.path)"),
		Why:  i18n.Text("watchdog должен знать, где лежит sing-box.exe, чтобы запустить ядро маршрутизации", "watchdog needs to locate sing-box.exe to start the routing engine"),
		HowToFix: []string{
			i18n.Text("Скачайте sing-box.exe командой: powershell -ExecutionPolicy Bypass -File scripts/fetch-singbox.ps1",
				"Download sing-box.exe with powershell -ExecutionPolicy Bypass -File scripts/fetch-singbox.ps1"),
			i18n.Text("Либо положите sing-box.exe вручную в ./sing-box/sing-box.exe", "Or place sing-box.exe at ./sing-box/sing-box.exe"),
			i18n.Text(`Либо в config.yaml укажите: singbox.path: "C:/path/to/sing-box.exe"`, `Or set singbox.path: "C:/path/to/sing-box.exe" in config.yaml`),
		},
		DocAnchor: "singbox-path",
	}
}

func errSingboxConfigModeInvalid(raw string) *Error {
	return &Error{
		Code: "singbox.config_mode_invalid",
		What: fmt.Sprintf(i18n.Text("singbox.config_mode = %q — недопустимое значение", "singbox.config_mode = %q is invalid"), raw),
		Why: i18n.Text("config_mode определяет, генерирует ли watchdog конфиг сам (auto) или использует ваш файл (manual)",
			"config_mode determines whether watchdog generates the sing-box configuration (auto) or reads your file (manual)"),
		HowToFix: []string{
			i18n.Text("В config.yaml установите singbox.config_mode: auto  (рекомендуется для большинства)", "Set singbox.config_mode: auto in config.yaml (recommended for most setups)"),
			i18n.Text("Или singbox.config_mode: manual и укажите singbox.config: путь/к/config.json", "Or set singbox.config_mode: manual and point singbox.config to your config.json"),
		},
		DocAnchor: "singbox-config-mode",
	}
}

func errSingboxTUNRequired() *Error {
	return &Error{
		Code: "singbox.tun_interface_required",
		What: i18n.Text("не задан singbox.tun_interface при config_mode=auto", "singbox.tun_interface is required in auto mode"),
		Why:  i18n.Text("в auto-режиме watchdog генерирует sing-box config и должен знать имя TUN-интерфейса", "watchdog needs the TUN interface name to generate the sing-box configuration"),
		HowToFix: []string{
			i18n.Text("В config.yaml укажите singbox.tun_interface: tun-watchdog (или другое имя)", "Set singbox.tun_interface to tun-watchdog or another interface name in config.yaml"),
			i18n.Text("Если sing-box ещё не установлен — запустите Routing Master (хоткей r/m в TUI)", "If sing-box is missing, open Routing Master [r/m]"),
			i18n.Text("Запустите wizard'а (хоткей w в TUI) — он подставит безопасное имя", "Open Advanced Wizard [w] to use the suggested interface name"),
		},
		DocAnchor: "singbox-tun-interface",
	}
}

func errSingboxEffectivePathRequired() *Error {
	return &Error{
		Code: "singbox.effective_path_required",
		What: i18n.Text("не задан singbox.effective_path при config_mode=auto", "singbox.effective_path is required in auto mode"),
		Why:  i18n.Text("watchdog должен знать, куда писать сгенерированный sing-box config", "watchdog needs a path for the generated sing-box configuration"),
		HowToFix: []string{
			i18n.Text("В config.yaml укажите singbox.effective_path: ./sing-box/config.json", "Set singbox.effective_path: ./sing-box/config.json in config.yaml"),
			i18n.Text("Запустите wizard (хоткей w в TUI) — он подставит значение по умолчанию", "Open Advanced Wizard [w] to use the default path"),
		},
		DocAnchor: "singbox-effective-path",
	}
}

func errSingboxManualConfigRequired() *Error {
	return &Error{
		Code: "singbox.config_required",
		What: i18n.Text("не задан singbox.config при config_mode=manual", "singbox.config is required in manual mode"),
		Why:  i18n.Text("в manual-режиме watchdog ожидает путь к готовому sing-box JSON-конфигу", "manual mode requires an existing sing-box JSON configuration"),
		HowToFix: []string{
			i18n.Text("Укажите singbox.config: путь/к/вашему/config.json в config.yaml", "Point singbox.config to your config.json in config.yaml"),
			i18n.Text("Либо переключитесь на singbox.config_mode: auto, чтобы watchdog генерировал config сам", "Or set singbox.config_mode: auto to generate the configuration"),
		},
		DocAnchor: "singbox-config-mode",
	}
}

func errReadConfig(path string, cause error) *Error {
	return &Error{
		Code: "config.read_failed",
		What: fmt.Sprintf(i18n.Text("не удалось прочитать %s", "could not read %s"), path),
		Why:  i18n.Text("файл отсутствует, недоступен по правам или путь указан неверно", "the file may be missing, unreadable, or at a different path"),
		HowToFix: []string{
			i18n.Text("Убедитесь, что файл существует: ", "Check that this file exists: ") + path,
			i18n.Text("Запустите watchdog из директории, где лежит config.yaml", "Start watchdog from the directory that contains config.yaml"),
			i18n.Text("Если файла нет — скопируйте config.example.yaml в config.yaml и отредактируйте", "If the file is missing, copy config.example.yaml to config.yaml and edit it"),
		},
		DocAnchor: "config-not-found",
		Cause:     cause,
	}
}

func errParseYAML(path string, cause error) *Error {
	return &Error{
		Code: "config.yaml_parse_failed",
		What: fmt.Sprintf(i18n.Text("YAML-синтаксис в %s невалиден", "invalid YAML syntax in %s"), path),
		Why:  i18n.Text("обычно это незакрытая кавычка, неверный отступ или табуляция вместо пробелов", "common causes include an unclosed quote, incorrect indentation, and tabs used for indentation"),
		HowToFix: []string{
			i18n.Text("Проверьте сообщение «Деталь:» — там указана строка с ошибкой", "Look for the line number under Details"),
			i18n.Text("Откройте config.yaml в редакторе с подсветкой YAML (VS Code, Notepad++)", "Open config.yaml in an editor with YAML highlighting, such as VS Code or Notepad++"),
			i18n.Text("Замените все табуляции на пробелы — YAML не допускает табы для отступов", "Replace tabs used for indentation with spaces"),
			i18n.Text("Сравните с config.example.yaml как с эталоном", "Compare your file with config.example.yaml"),
		},
		DocAnchor: "yaml-parse-error",
		Cause:     cause,
	}
}
