package winnet

import (
	"errors"
	"net/netip"
	"testing"
)

// The two "no rights" codes mean lack of rights only for a process that lacks
// them. An elevated pilot got 317 for a row that was gone a moment later
// (2026-09-27) and told the user to start it elevated; the code must be read
// together with the token.
func TestClassifyCloseCode_BlamesElevationOnlyWhenUnelevated(t *testing.T) {
	local := netip.MustParseAddrPort("127.0.0.1:52000")
	remote := netip.MustParseAddrPort("127.0.0.1:3065")

	for _, code := range []uint32{errAccessDenied, errMRMidNotFound} {
		if err := classifyCloseCode(code, false, local, remote); !errors.Is(err, ErrCloseNeedsElevation) {
			t.Errorf("code %d unelevated: err = %v, want ErrCloseNeedsElevation", code, err)
		}
		err := classifyCloseCode(code, true, local, remote)
		if errors.Is(err, ErrCloseNeedsElevation) {
			t.Errorf("code %d elevated: blamed elevation, which the process has", code)
		}
		if !errors.Is(err, ErrCloseRefused) {
			t.Errorf("code %d elevated: err = %v, want ErrCloseRefused", code, err)
		}
	}

	if err := classifyCloseCode(0, false, local, remote); err != nil {
		t.Errorf("code 0: err = %v, want nil", err)
	}
	if err := classifyCloseCode(87, true, local, remote); err == nil ||
		errors.Is(err, ErrCloseRefused) || errors.Is(err, ErrCloseNeedsElevation) {
		t.Errorf("code 87: err = %v, want a plain error carrying the code", err)
	}
}
