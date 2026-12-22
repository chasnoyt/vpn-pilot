package buildinfo

import "testing"

func TestLabelFormatsBuildMetadata(t *testing.T) {
	restore := setBuildInfoForTest("5012", "2026-04-26T20:48:00+03:00")
	defer restore()

	if got, want := Label(), "build #5012, 26.04 20:48"; got != want {
		t.Fatalf("Label() = %q, want %q", got, want)
	}
}

func TestLabelEmptyWhenMetadataMissingOrInvalid(t *testing.T) {
	tests := []struct {
		name   string
		number string
		stamp  string
	}{
		{name: "empty", number: "", stamp: ""},
		{name: "missing time", number: "1", stamp: ""},
		{name: "bad number", number: "dev", stamp: "2026-04-26T20:48:00+03:00"},
		{name: "bad time", number: "1", stamp: "26.04 20:48"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			restore := setBuildInfoForTest(tc.number, tc.stamp)
			defer restore()
			if got := Label(); got != "" {
				t.Fatalf("Label() = %q, want empty", got)
			}
		})
	}
}

func setBuildInfoForTest(number, stamp string) func() {
	prevNumber, prevTime := Number, Time
	Number, Time = number, stamp
	return func() {
		Number, Time = prevNumber, prevTime
	}
}

func TestStringFormatsVersion(t *testing.T) {
	restore := setStringVarsForTest("0.1", "147", "2026-06-06T18:41:15+03:00")
	defer restore()

	if got, want := String(), "v0.1"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func TestStringFallsBackToDefaultsWhenUnset(t *testing.T) {
	restore := setStringVarsForTest("", "", "")
	defer restore()

	if got, want := String(), "v0.0"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func setStringVarsForTest(version, buildNumber, buildTime string) func() {
	prevVersion, prevBuildNumber, prevBuildTime := Version, BuildNumber, BuildTime
	Version, BuildNumber, BuildTime = version, buildNumber, buildTime
	return func() {
		Version, BuildNumber, BuildTime = prevVersion, prevBuildNumber, prevBuildTime
	}
}
