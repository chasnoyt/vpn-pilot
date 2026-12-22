package wizard

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewStep_ViewContainsRenderedYAML(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.height = 80 // enough room to see full YAML past the doctor findings
	advanceToReview(t, w)
	v := w.RenderString()
	for _, want := range []string{"singbox:", "logging:", "supervisor:"} {
		if !strings.Contains(v, want) {
			t.Errorf("review view missing %q in YAML preview; got:\n%s", want, v)
		}
	}
}

func TestReviewStep_ViewShowsDoctorFindings(t *testing.T) {
	// stubSystem has FileExists=false → doctor.checkSingBox reports ERROR for
	// missing sing-box binary. Doctor findings are rendered first so they
	// appear within any reasonable frame height.
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToReview(t, w)
	v := w.RenderString()
	if !strings.Contains(v, "ERROR") {
		t.Errorf("review view should show ERROR doctor finding with stub system (FileExists=false); got:\n%s", v)
	}
}

func TestReviewStep_ViewNonEmpty(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToReview(t, w)
	if v := w.RenderString(); v == "" {
		t.Error("review view should not be empty")
	}
}

func TestReviewStep_ViewNoErrorsWhenFilesExist(t *testing.T) {
	// FileExists=true means sing-box binary and config are "present".
	// checkSingBox produces no ERROR findings; adapter/bind checks may emit WARN.
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.sys.FileExists = func(string) bool { return true }
	advanceToReview(t, w)
	v := w.RenderString()
	if strings.Contains(v, "ERROR") {
		t.Errorf("review view should have no ERROR findings when files exist; got:\n%s", v)
	}
}
