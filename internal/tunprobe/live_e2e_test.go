//go:build e2e_tunprobe

// Live proof of the B133 signature: TCP into the pilot's own TUN is dead while
// UDP through the same TUN answers.
//
// Run against a real machine with the tunnel up:
//
//	go test -tags=e2e_tunprobe -v -count=1 ./internal/tunprobe/
//	$env:TUNPROBE_PEER = '10.44.0.2'   # only if the TUN block was relocated
//
// What it demonstrates, in one shot against one address and one port:
//
//   - UDP to <tun-peer>:53 answers. The route rule {inbound: tun-in, port: 53}
//     hijacks it inside sing-box, with no outbound involved, so a reply proves
//     packets reach sing-box through the TUN.
//   - TCP to the SAME address and port either connects (healthy) or hangs until
//     the timeout. When UDP answered and TCP did not, the tunnel's TCP plane is
//     dead — and nothing else in the pilot reports it (2026-07-27, 2026-08-09).
//
// Nothing here is asserted as a failure: on a healthy box both legs pass, and on
// a box with no tunnel neither does. The test reports the verdict and fails only
// if the probe itself could not run — its value is the measurement, not a red
// bar. It exists so the next person can reproduce the diagnosis in ten seconds
// instead of the hours the first diagnosis cost.
package tunprobe

import (
	"context"
	"os"
	"testing"
	"time"

	"singbox-watchdog/internal/sbgen"
)

func TestLive_TUNPlane(t *testing.T) {
	peer := os.Getenv("TUNPROBE_PEER")
	if peer == "" {
		derived, ok := PeerAddress(sbgen.TUNAddress())
		if !ok {
			t.Fatalf("cannot derive the TUN peer from %q; set TUNPROBE_PEER", sbgen.TUNAddress())
		}
		peer = derived
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	res := NewProber(peer, 2*time.Second).Probe(ctx)
	t.Logf("peer=%s udp=%v tcp=%v cause=%q err=%q elapsed=%s",
		res.Peer, res.UDPOK, res.TCPOK, res.Cause, res.Err, time.Since(start).Round(time.Millisecond))

	switch {
	case res.TCPPlaneDead():
		t.Logf("VERDICT: TCP plane DEAD — the TUN answers UDP in-process but never completes a TCP connection. "+
			"Apps that dial TCP without a local proxy have no connectivity through the tunnel (B133); cause=%s", res.Cause)
	case res.UDPOK && res.TCPOK:
		t.Log("VERDICT: both planes alive — the TUN carries UDP and TCP")
	case !res.UDPOK && !res.TCPOK:
		t.Log("VERDICT: nothing answers at the peer — the tunnel is down, or the TUN block was relocated (set TUNPROBE_PEER)")
	default:
		t.Log("VERDICT: TCP alive without the UDP hijack — unusual; check whether the port-53 route rule is still emitted")
	}
}
