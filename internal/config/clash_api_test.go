package config

import (
	"testing"
)

func TestClashAPI_IsEnabled_NilDefault(t *testing.T) {
	c := ClashAPI{}
	if !c.IsEnabled() {
		t.Fatalf("nil Enabled should default to true")
	}
}

func TestClashAPI_IsEnabled_ExplicitFalse(t *testing.T) {
	disabled := false
	c := ClashAPI{Enabled: &disabled}
	if c.IsEnabled() {
		t.Fatalf("explicit false should disable")
	}
}

func TestClashAPI_IsEnabled_ExplicitTrue(t *testing.T) {
	enabled := true
	c := ClashAPI{Enabled: &enabled}
	if !c.IsEnabled() {
		t.Fatalf("explicit true should enable")
	}
}

func TestClashAPI_HostPort(t *testing.T) {
	cases := map[string]struct {
		url  string
		want string
	}{
		"empty":              {"", ""},
		"full url":           {"http://127.0.0.1:9090", "127.0.0.1:9090"},
		"https url":          {"https://api.example:8443", "api.example:8443"},
		"hostport only":      {"127.0.0.1:9090", "127.0.0.1:9090"},
		"hostport bind-all":  {"0.0.0.0:9095", "0.0.0.0:9095"},
		"trailing slash":     {"http://127.0.0.1:9090/", "127.0.0.1:9090"},
		"no port plain host": {"localhost", "localhost"},
		"whitespace":         {"  http://127.0.0.1:9090  ", "127.0.0.1:9090"},
	}
	for name, tc := range cases {
		c := ClashAPI{URL: tc.url}
		if got := c.HostPort(); got != tc.want {
			t.Errorf("%s: got %q want %q", name, got, tc.want)
		}
	}
}

func TestApplyDefaults_ClashAPI_FillsEnabledAndURL(t *testing.T) {
	c := &Config{SingBox: SingBox{ConfigMode: SingBoxConfigModeAuto}}
	applyDefaults(c)

	if c.ClashAPI.Enabled == nil || !*c.ClashAPI.Enabled {
		t.Fatalf("Enabled should default to true ptr, got %+v", c.ClashAPI.Enabled)
	}
	if c.ClashAPI.URL != DefaultClashAPIURL {
		t.Errorf("URL = %q, want default %q", c.ClashAPI.URL, DefaultClashAPIURL)
	}
}

func TestApplyDefaults_ClashAPI_RespectsExplicitDisable(t *testing.T) {
	disabled := false
	c := &Config{
		SingBox:  SingBox{ConfigMode: SingBoxConfigModeAuto},
		ClashAPI: ClashAPI{Enabled: &disabled},
	}
	applyDefaults(c)

	if c.ClashAPI.IsEnabled() {
		t.Errorf("explicit disable should survive applyDefaults")
	}
	if c.ClashAPI.URL != "" {
		t.Errorf("disabled should leave URL empty, got %q", c.ClashAPI.URL)
	}
}

func TestApplyDefaults_ClashAPI_KeepsExplicitURL(t *testing.T) {
	c := &Config{
		SingBox:  SingBox{ConfigMode: SingBoxConfigModeAuto},
		ClashAPI: ClashAPI{URL: "http://0.0.0.0:9095"},
	}
	applyDefaults(c)

	if c.ClashAPI.URL != "http://0.0.0.0:9095" {
		t.Errorf("explicit URL overridden: %q", c.ClashAPI.URL)
	}
}

func TestValidateClashAPI_DisabledSkipsURLCheck(t *testing.T) {
	disabled := false
	c := &Config{ClashAPI: ClashAPI{Enabled: &disabled, URL: ""}}
	if err := c.validateClashAPI(); err != nil {
		t.Errorf("disabled with empty URL should pass, got %v", err)
	}
}

func TestValidateClashAPI_EnabledRequiresURL(t *testing.T) {
	c := &Config{ClashAPI: ClashAPI{URL: ""}}
	if err := c.validateClashAPI(); err == nil {
		t.Errorf("enabled with empty URL should fail")
	}
}

func TestValidateClashAPI_AcceptsHostPort(t *testing.T) {
	c := &Config{ClashAPI: ClashAPI{URL: "127.0.0.1:9090"}}
	if err := c.validateClashAPI(); err != nil {
		t.Errorf("hostport should pass, got %v", err)
	}
}

func TestValidateClashAPI_AcceptsURL(t *testing.T) {
	c := &Config{ClashAPI: ClashAPI{URL: "http://127.0.0.1:9090"}}
	if err := c.validateClashAPI(); err != nil {
		t.Errorf("URL should pass, got %v", err)
	}
}

func TestValidateClashAPI_RejectsBadHostPort(t *testing.T) {
	c := &Config{ClashAPI: ClashAPI{URL: "no-port-here"}}
	if err := c.validateClashAPI(); err == nil {
		t.Errorf("bad hostport should fail")
	}
}

func TestValidateClashAPI_RejectsURLWithoutHost(t *testing.T) {
	c := &Config{ClashAPI: ClashAPI{URL: "http://"}}
	if err := c.validateClashAPI(); err == nil {
		t.Errorf("URL without host should fail")
	}
}

// B69a: wildcard bind without a secret exposes the Clash API to the LAN.
func TestClashAPIBindWarning(t *testing.T) {
	disabled := false
	cases := map[string]struct {
		api  ClashAPI
		warn bool
	}{
		"wildcard v4 no secret": {ClashAPI{URL: "0.0.0.0:9090"}, true},
		"wildcard v4 url":       {ClashAPI{URL: "http://0.0.0.0:9095"}, true},
		"wildcard v6 no secret": {ClashAPI{URL: "[::]:9090"}, true},
		"empty host":            {ClashAPI{URL: ":9090"}, true},
		"wildcard with secret":  {ClashAPI{URL: "0.0.0.0:9090", Secret: "s3cret"}, false},
		"loopback no secret":    {ClashAPI{URL: "http://127.0.0.1:9090"}, false},
		"loopback hostport":     {ClashAPI{URL: "127.0.0.1:9090"}, false},
		"disabled wildcard":     {ClashAPI{Enabled: &disabled, URL: "0.0.0.0:9090"}, false},
		"specific lan ip":       {ClashAPI{URL: "192.168.1.10:9090"}, false},
	}
	for name, tc := range cases {
		c := &Config{ClashAPI: tc.api}
		got := c.clashAPIBindWarning()
		if tc.warn && got == "" {
			t.Errorf("%s: expected a warning", name)
		}
		if !tc.warn && got != "" {
			t.Errorf("%s: unexpected warning %q", name, got)
		}
	}
}
