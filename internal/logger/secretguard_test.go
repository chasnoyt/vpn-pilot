package logger

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// forbiddenSecretLeak matches the high-signal "secret field = value-verb" shape
// that formats a credential into a string, e.g. `privateKey=%s`, `psk: %v`.
// Only unambiguous credential keys are listed so a legitimate field-name /
// whitelist literal ("privateKey") or a non-value message ("privateKey rotated")
// does not trip it — a match means a credential VALUE is being interpolated,
// which the AGENTS secret policy forbids in any log/echo path. Deliberately
// omits the noisy keys (id / secret / token / seed / cookie / publicKey): they
// have legitimate non-secret uses and would false-positive; guard those by
// review, not this tripwire.
var forbiddenSecretLeak = regexp.MustCompile(`(?i)(privatekey|presharedkey|mldsa65seed|apikey|\bpsk\b|\bpassword\b)\s*[:=]\s*%`)

// TestNoSecretFieldFormattedIntoStrings is a regression tripwire (B115.3): it
// AST-scans every non-test .go file under internal/ for string literals that
// interpolate a credential field's value. It cannot prove the absence of all
// leaks, but it catches the obvious `fmt.Sprintf("psk=%s", ...)` class before it
// ships — the single most likely way a secret reaches watchdog.log.
func TestNoSecretFieldFormattedIntoStrings(t *testing.T) {
	root := repoInternalDir(t)
	fset := token.NewFileSet()

	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return nil // build-tagged stub or unparseable in this context — skip
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				val = lit.Value
			}
			if forbiddenSecretLeak.MatchString(val) {
				pos := fset.Position(lit.Pos())
				t.Errorf("possible secret leak at %s:%d — a credential value is formatted into a string: %q\n"+
					"AGENTS secret policy: never echo privateKey/psk/password/apikey/... VALUES. If this is a false positive, reword the literal.",
					filepath.Base(pos.Filename), pos.Line, val)
			}
			return true
		})
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk internal/: %v", walkErr)
	}
}

// TestForbiddenSecretLeakRegex proves the tripwire is not vacuous: it must fire
// on credential-value formatting and stay quiet on field names / safe messages.
func TestForbiddenSecretLeakRegex(t *testing.T) {
	leaks := []string{
		`privateKey=%s`, `psk: %v`, `password=%q`, `apikey=%s`,
		`mldsa65seed=%x`, `presharedkey = %s`, `PrivateKey:%s`,
	}
	for _, s := range leaks {
		if !forbiddenSecretLeak.MatchString(s) {
			t.Errorf("must flag as a leak: %q", s)
		}
	}
	safe := []string{
		`privateKey`, `privateKey rotated`, `found %d privateKey entries`,
		`id=%s`, `secret=%s`, `token=%s`, // deliberately-omitted noisy keys
		`disk usage %d`, `no proxy`, `whisper=%s`,
	}
	for _, s := range safe {
		if forbiddenSecretLeak.MatchString(s) {
			t.Errorf("must NOT flag as a leak: %q", s)
		}
	}
}

// repoInternalDir resolves the internal/ tree from this test file's own compiled
// path, so it works regardless of the test's working directory.
func repoInternalDir(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test file path via runtime.Caller")
	}
	// internal/logger/secretguard_test.go -> up two dirs = internal/
	return filepath.Dir(filepath.Dir(thisFile))
}
