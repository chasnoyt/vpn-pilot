package discover

import (
	"errors"
	"testing"

	"singbox-watchdog/internal/winproc"
)

func TestExtractAppEnv_CaseInsensitiveAndTrim(t *testing.T) {
	entry := appEnvCatalog["curl"]
	env := map[string]string{
		"http_proxy":     "http://10.0.0.1:8080", // lowercase
		"HTTPS_PROXY":    "  ",                    // blank -> skipped
		"CURL_CA_BUNDLE": `C:\certs\ca.pem`,
		"UNRELATED":      "ignored",
	}
	got := extractAppEnv(1234, "curl", entry, env)
	names := map[string]AppEnvVar{}
	for _, v := range got {
		names[v.Name] = v
	}
	if v, ok := names["HTTP_PROXY"]; !ok || v.Value != "http://10.0.0.1:8080" {
		t.Errorf("HTTP_PROXY not resolved from lowercase key: %+v", names)
	}
	if _, ok := names["HTTPS_PROXY"]; ok {
		t.Errorf("blank HTTPS_PROXY should be skipped: %+v", names)
	}
	if v, ok := names["CURL_CA_BUNDLE"]; !ok || v.Class != ClassCABundle {
		t.Errorf("CA bundle var missing or wrong class: %+v", names)
	}
	if _, ok := names["UNRELATED"]; ok {
		t.Errorf("non-catalog var leaked into output: %+v", names)
	}
}

func TestExtractAppEnv_JVMIgnored(t *testing.T) {
	entry := appEnvCatalog["java"]
	env := map[string]string{"HTTP_PROXY": "http://10.0.0.1:3128"}
	got := extractAppEnv(9, "java", entry, env)
	if len(got) != 1 {
		t.Fatalf("want 1 var, got %d: %+v", len(got), got)
	}
	if !got[0].Ignored {
		t.Errorf("JVM HTTP_PROXY should be marked Ignored: %+v", got[0])
	}
	if got[0].Note == "" {
		t.Errorf("expected an ignore note: %+v", got[0])
	}
}

func TestRedactEnvValue(t *testing.T) {
	cases := []struct {
		class EnvClass
		in    string
		want  string
	}{
		{ClassProxy, "http://user:secret@proxy.corp:8080", "http://***@proxy.corp:8080"},
		{ClassProxy, "user:secret@10.0.0.1:1080", "***@10.0.0.1:1080"},
		{ClassProxy, "http://proxy.corp:8080", "http://proxy.corp:8080"},
		{ClassEndpoint, "tcp://user:pw@dockerhost:2375", "tcp://***@dockerhost:2375"},
		{ClassBypass, "localhost,127.0.0.1,.corp", "localhost,127.0.0.1,.corp"},
		{ClassCABundle, `C:\certs\ca.pem`, `C:\certs\ca.pem`},
		{ClassOption, "-Dhttp.proxyHost=10.0.0.1 -Dhttp.proxyPassword=hunter2", "-Dhttp.proxyHost=10.0.0.1 -Dhttp.proxyPassword=***"},
	}
	for _, c := range cases {
		if got := redactEnvValue(c.class, c.in); got != c.want {
			t.Errorf("redactEnvValue(%s, %q) = %q, want %q", c.class, c.in, got, c.want)
		}
	}
}

func TestAppEnv_ScansCatalogMatchedOnly(t *testing.T) {
	origSnap := processSnapshotFn
	origEnv := processEnvFn
	t.Cleanup(func() {
		processSnapshotFn = origSnap
		processEnvFn = origEnv
	})

	processSnapshotFn = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{
			{PID: 100, Name: "git"},
			{PID: 200, Name: "node"},
			{PID: 300, Name: "explorer"}, // not in catalog -> skipped
			{PID: 400, Name: "java"},     // protected -> NoAccess
		}, nil
	}
	processEnvFn = func(pid uint32) (map[string]string, error) {
		switch pid {
		case 100:
			return map[string]string{"HTTPS_PROXY": "http://10.0.0.1:8080"}, nil
		case 200:
			return map[string]string{"NO_PROXY": "localhost"}, nil
		case 400:
			return nil, winproc.ErrEnvUnavailable
		}
		return nil, errors.New("unexpected pid")
	}

	info := AppEnv()
	if info.Scanned != 3 { // git, node, java (explorer not counted)
		t.Errorf("Scanned = %d, want 3", info.Scanned)
	}
	if info.NoAccess != 1 {
		t.Errorf("NoAccess = %d, want 1", info.NoAccess)
	}
	if len(info.Vars) != 2 {
		t.Fatalf("Vars = %d, want 2: %+v", len(info.Vars), info.Vars)
	}
	// Sorted by process name: git before node.
	if info.Vars[0].Process != "git" || info.Vars[1].Process != "node" {
		t.Errorf("unexpected order: %+v", info.Vars)
	}
	if !info.HasAny() {
		t.Error("HasAny should be true")
	}
}
