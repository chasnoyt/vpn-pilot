// Package i18n selects the language used by pilot-owned messages.
package i18n

import (
	"fmt"
	"os"
	"strings"
)

const Env = "VPN_PILOT_LANG"

// defaultLanguage is set by the linker: English in a release, and in a local
// build the site pack's ui_language or English (scripts/build.ps1). The value
// below applies only to go run and go test.
var defaultLanguage = "ru"

var language = defaultLanguage

// Configure is called once at startup, before any supervisor or UI work.
// An explicit command-line selection takes priority over the environment.
func Configure(override string) error {
	if override == "" {
		override = os.Getenv(Env)
	}
	if strings.TrimSpace(override) == "" {
		language = defaultLanguage
		return nil
	}
	switch value := strings.ToLower(strings.TrimSpace(override)); value {
	case "en", "ru":
		language = value
		return nil
	default:
		return fmt.Errorf("invalid language %q (use en or ru)", override)
	}
}

func Language() string { return language }

// Text selects from the current mixed Russian copy and its English translation.
func Text(russian, english string) string {
	if language == "en" {
		return english
	}
	return russian
}

// Message stores both forms for catalogs initialized before Configure.
type Message struct {
	Russian string
	English string
}

func (m Message) String() string { return Text(m.Russian, m.English) }
