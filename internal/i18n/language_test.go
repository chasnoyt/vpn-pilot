package i18n

import "testing"

func TestConfigureLanguage(t *testing.T) {
	previous := Language()
	t.Cleanup(func() { _ = Configure(previous) })
	t.Setenv(Env, "en")
	if err := Configure(""); err != nil || Text("Русский", "English") != "English" {
		t.Fatalf("environment selection: language = %s, error = %v", Language(), err)
	}
	if err := Configure("RU"); err != nil || Text("Русский", "English") != "Русский" {
		t.Fatalf("explicit selection: language = %s, error = %v", Language(), err)
	}
	if err := Configure("fr"); err == nil {
		t.Fatal("unsupported language accepted")
	}
	t.Setenv(Env, "")
	if err := Configure(""); err != nil || Language() != defaultLanguage {
		t.Fatalf("build default: language = %s, error = %v", Language(), err)
	}
}
