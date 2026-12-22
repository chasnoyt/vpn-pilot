package config

import (
	"fmt"
	"strings"
)

// Error is a user-facing config error with separate "What", "Why", and
// "How to fix" sections plus an anchor into USERGUIDE.md. The Error()
// method returns a single-line summary so existing callers (loggers,
// fmt.Println) keep working; FormatMultiline returns the full ru-language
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
	fmt.Fprintf(&b, "Что:    %s\n", e.What)
	if e.Why != "" {
		fmt.Fprintf(&b, "Почему: %s\n", e.Why)
	}
	if e.Cause != nil {
		fmt.Fprintf(&b, "Деталь: %v\n", e.Cause)
	}
	if len(e.HowToFix) > 0 {
		b.WriteString("Как исправить:\n")
		for i, step := range e.HowToFix {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, step)
		}
	}
	if e.DocAnchor != "" {
		fmt.Fprintf(&b, "Подробнее: USERGUIDE.md#%s\n", e.DocAnchor)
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
		What: "не задан путь к sing-box.exe (singbox.path)",
		Why:  "watchdog должен знать, где лежит sing-box.exe, чтобы запустить ядро маршрутизации",
		HowToFix: []string{
			"Скачайте sing-box.exe командой: powershell -ExecutionPolicy Bypass -File scripts/fetch-singbox.ps1",
			"Либо положите sing-box.exe вручную в ./sing-box/sing-box.exe",
			"Либо в config.yaml укажите: singbox.path: \"C:/path/to/sing-box.exe\"",
		},
		DocAnchor: "singbox-path",
	}
}

func errSingboxConfigModeInvalid(raw string) *Error {
	return &Error{
		Code: "singbox.config_mode_invalid",
		What: fmt.Sprintf("singbox.config_mode = %q — недопустимое значение", raw),
		Why:  "config_mode определяет, генерирует ли watchdog конфиг сам (auto) или использует ваш файл (manual)",
		HowToFix: []string{
			"В config.yaml установите singbox.config_mode: auto  (рекомендуется для большинства)",
			"Или singbox.config_mode: manual и укажите singbox.config: путь/к/config.json",
		},
		DocAnchor: "singbox-config-mode",
	}
}

func errSingboxTUNRequired() *Error {
	return &Error{
		Code: "singbox.tun_interface_required",
		What: "не задан singbox.tun_interface при config_mode=auto",
		Why:  "в auto-режиме watchdog генерирует sing-box config и должен знать имя TUN-интерфейса",
		HowToFix: []string{
			"В config.yaml укажите singbox.tun_interface: tun-watchdog (или другое имя)",
			"Если sing-box ещё не установлен — запустите Routing Master (хоткей r/m в TUI)",
			"Запустите wizard'а (хоткей w в TUI) — он подставит безопасное имя",
		},
		DocAnchor: "singbox-tun-interface",
	}
}

func errSingboxEffectivePathRequired() *Error {
	return &Error{
		Code: "singbox.effective_path_required",
		What: "не задан singbox.effective_path при config_mode=auto",
		Why:  "watchdog должен знать, куда писать сгенерированный sing-box config",
		HowToFix: []string{
			"В config.yaml укажите singbox.effective_path: ./sing-box/config.json",
			"Запустите wizard (хоткей w в TUI) — он подставит значение по умолчанию",
		},
		DocAnchor: "singbox-effective-path",
	}
}

func errSingboxManualConfigRequired() *Error {
	return &Error{
		Code: "singbox.config_required",
		What: "не задан singbox.config при config_mode=manual",
		Why:  "в manual-режиме watchdog ожидает путь к готовому sing-box JSON-конфигу",
		HowToFix: []string{
			"Укажите singbox.config: путь/к/вашему/config.json в config.yaml",
			"Либо переключитесь на singbox.config_mode: auto, чтобы watchdog генерировал config сам",
		},
		DocAnchor: "singbox-config-mode",
	}
}

func errReadConfig(path string, cause error) *Error {
	return &Error{
		Code: "config.read_failed",
		What: fmt.Sprintf("не удалось прочитать %s", path),
		Why:  "файл отсутствует, недоступен по правам или путь указан неверно",
		HowToFix: []string{
			"Убедитесь, что файл существует: " + path,
			"Запустите watchdog из директории, где лежит config.yaml",
			"Если файла нет — скопируйте config.example.yaml в config.yaml и отредактируйте",
		},
		DocAnchor: "config-not-found",
		Cause:     cause,
	}
}

func errParseYAML(path string, cause error) *Error {
	return &Error{
		Code: "config.yaml_parse_failed",
		What: fmt.Sprintf("YAML-синтаксис в %s невалиден", path),
		Why:  "обычно это незакрытая кавычка, неверный отступ или табуляция вместо пробелов",
		HowToFix: []string{
			"Проверьте сообщение «Деталь:» — там указана строка с ошибкой",
			"Откройте config.yaml в редакторе с подсветкой YAML (VS Code, Notepad++)",
			"Замените все табуляции на пробелы — YAML не допускает табы для отступов",
			"Сравните с config.example.yaml как с эталоном",
		},
		DocAnchor: "yaml-parse-error",
		Cause:     cause,
	}
}
