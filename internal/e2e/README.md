# internal/e2e — vpn-pilot E2E test harness

This directory hosts opt-in end-to-end tests that exercise the **full
sbgen → sing-box → outbound** path with real binaries, but without
real VPN clients. The goal is to catch regressions where the YAML
config validates and the unit tests pass yet a routing rule does not
actually steer traffic to the intended outbound at runtime.

The harness is layered so each test answers a different question.

## Layer 1 — `e2e_route_policy` (this file)

**Question:** does my `routing.rules[]` translate, end-to-end, into
sing-box choosing the outbound I asked for?

**How:**

1. Each `type: proxy` client in the test fixture is replaced by a
   **fake SOCKS5 server** running in-process (`harness.StartFakeSOCKS`).
   sing-box dials the fake exactly as it would a real
   Karing/v2rayN/Hiddify endpoint.
2. The fake completes a NO-AUTH SOCKS5 CONNECT handshake, records the
   request, then writes a `TAG=<name>\n` magic line back. sing-box
   transparently pipes those bytes to the test client.
3. The test reads the magic line through sing-box's own SOCKS inbound
   (the generator's TUN inbound is patched away — no admin, no driver).
4. A second attribution signal — sing-box's clash-api `/connections` —
   is queried in parallel; its `chains[0]` outbound tag must match the
   magic line. **Two independent signals agreeing is overdetermined
   evidence.** Either alone would be ambiguous.
5. The literal `direct` outbound has no SOCKS hop, so attribution comes
   from a `TagListener` bound to the destination IP.

**Hermetic:** no admin, no TUN, no real network. Only requirement is
`./sing-box/sing-box.exe` (or `SINGBOX_BINARY` env override).

**Run:**

```powershell
task test:e2e:policy
# or directly:
go test -tags=e2e_route_policy -timeout 60s -count=1 ./internal/e2e/...
```

The full suite is ~1 second once sing-box is warm. The harness lives in
`internal/e2e/harness/` and is itself guarded by the same build tag —
no public symbol leaks into a stock `go vet`.

### What Layer 1 catches

- sbgen drops a routing rule on YAML schema change.
- sbgen routes by the wrong field after a refactor.
- `routing.default` regression (e.g. always picks the first outbound).
- The override pipeline (`extra_*` + RFC 6902 patches) silently breaks
  on `sbgen.Write`.
- sing-box ships a `route.rules` schema change that breaks every config.
- Clash-api wiring (`experimental.clash_api.external_controller`) stops
  emitting per-connection routing decisions.

### What Layer 1 does NOT catch

- Bugs that depend on real Karing/OpenVPN startup (port binding, TAP
  adapter, credential prompts).
- Windows OS-level issues — TUN driver, default-route ownership,
  DNS leak through `dnscache.exe`.
- Anything that requires admin or a live internet route.

Layer 2 covers the underlay-specific subset of those.

## Layer 2 — `e2e_full` (real Karing + OpenVPN)

**Question:** with my real Karing tray app and OpenVPN tunnel, do
requests routed via `via:karing` actually egress through Karing's
public IP, and do `via:openvpn-corp-x` requests reach corp endpoints
through the TAP adapter?

**How:**

1. Reads `.local/e2e.env` (or `./e2e.env`) for the runtime knobs:
   `KARING_PORT`, `EGRESS_REFLECTOR_URL`, `KARING_EGRESS_CIDR`,
   `OPENVPN_ADAPTER`, `OPENVPN_TEST_HOST`, `OPENVPN_TEST_PORT`. See
   `fixtures/e2e.env.example` for the template.
2. Verifies the Karing surface (TCP LISTEN on the configured port).
   Skips with an actionable message if Karing isn't running.
3. Probes the OpenVPN adapter via PowerShell `Get-NetAdapter` /
   `Get-NetIPAddress`. If `Status != Up` or no IPv4 — OpenVPN cases
   skip individually, the rest of the suite still runs.
4. Generates a fixture pointing at the real Karing port and real
   adapter, runs `sbgen.Write`, spawns its own sing-box on a SOCKS
   inbound (no TUN — coexists peacefully with Karing's TUN).
5. Drives three cases:
   - **Karing egress:** dial sing-box → CONNECT
     `api.ipify.org:443` → reads response body. Asserts the IP
     falls in `KARING_EGRESS_CIDR` (when configured) and clash-api
     reports `chains[0] = "karing"`.
   - **Direct:** dial 127.0.0.1:tagListener → reads `TAG=...` magic.
     clash-api reports `chains[0] = "direct"`.
   - **OpenVPN reachability:** dial sing-box → CONNECT
     `OPENVPN_TEST_HOST:OPENVPN_TEST_PORT`. Asserts SOCKS reply is
     success and clash-api reports `chains[0] = "openvpn-corp-x"`.

**Not hermetic:** needs internet, needs Karing running, optionally
needs OpenVPN connected. Designed as a *regression harness* — skips
gracefully on missing prereqs.

**Run:**

```powershell
task test:e2e:full
# or directly:
go test -tags=e2e_full -timeout 180s -count=1 ./internal/e2e/...
```

### What Layer 2 catches that Layer 1 misses

- Karing.exe stops binding port 3067 (e.g. tray died, GUI hung).
- Real egress IP goes through wrong network (DNS leak, route hijack).
- sing-box's `socks` outbound dialer breaks on the live Karing.
- OpenVPN adapter is "Up" but has no usable IPv4 (handshake half-done).
- sing-box's `direct, bind_interface: <adapter>` fails to bind to a
  TUN/TAP adapter's source IP — bytes leak through wrong NIC.
- Real corp endpoint becomes unreachable through the configured
  `via:openvpn-corp-x` outbound.

### What Layer 2 still does NOT cover

- TUN ownership, default-route conflict resolution, DNS storm-guard
  effectiveness — those need an admin-mode Layer that swaps the SOCKS
  inbound for an actual TUN inbound.
- Restart / freeze / activator behavior — those are unit-tested in
  `internal/process`, `internal/activator`, `internal/orchestrator`.

## Layer 3 — `e2e_route_policy` (failure-mode regression)

**Question:** when a routing rule selects a broken path, does the
request actually fail, or does it silently fall through to a working
but wrong path? Silent fallthrough turns `outbound: block` into a
security hole.

**How:**

Hermetic, same harness as Layer 1, runs under the same build tag and
the same `task test:e2e:policy` invocation. Three cases:

1. `block_outbound_refuses_connect` — routing rule points at the
   literal `block` outbound. sing-box must reply with non-zero SOCKS
   REP (RFC 1928 §6). Confirmed: REP=0x02 "connection not allowed
   by ruleset" on sing-box 1.11.x.
2. `dead_proxy_upstream_yields_no_bytes` — proxy outbound points at
   a port we allocated and immediately released. sing-box's upstream
   dial must fail; the inbound conn must not yield bytes. Confirmed:
   REP=0x01 general failure.
3. `nonexistent_bind_interface_yields_no_bytes` — tunnel outbound
   bound to a Windows adapter name that doesn't exist. sing-box's
   interface-bound dial must fail. Confirmed: REP=0x01.

The test is tolerant of *how* sing-box surfaces the failure: a non-zero
SOCKS REP, an immediate EOF after handshake, or a read error are all
acceptable. The single forbidden outcome is "SOCKS handshake succeeds
AND the conn returns bytes" — that means sing-box silently routed
somewhere that worked, which is a regression.

### `.local/e2e.env` setup

Copy the template once, then evolve it:

```powershell
Copy-Item internal/e2e/fixtures/e2e.env.example .local/e2e.env
```

Filled-in values you'll discover by running:

- `KARING_EGRESS_CIDR` — run the test once, watch `egress reflector
  body:` log line for the real public IP, then put a /24 around it.
- `OPENVPN_TEST_HOST` — pick a corp-only TCP target you know is
  reachable through your OpenVPN profile. Without it, OpenVPN cases
  skip even when the adapter is Up.

## Files

| File | Purpose | Build tag |
| --- | --- | --- |
| `policy_test.go` | Layer-1 test — fake-SOCKS routing attribution | `e2e_route_policy` |
| `negative_test.go` | Layer-3 test — failure-mode regression | `e2e_route_policy` |
| `full_test.go` | Layer-2 test — real Karing + OpenVPN attribution | `e2e_full` |
| `fixtures/e2e.env.example` | Template for `.local/e2e.env` | (text only) |
| `harness/util.go` | `ResolveSingBoxBinary`, `MustFreePort`, `WaitForListen`, `WaitForClashAPI` | both |
| `harness/fakesocks.go` | `FakeOutbound` (SOCKS5 oracle) + `TagListener` (direct oracle) | both |
| `harness/socksclient.go` | `DialThroughSOCKS` — minimal SOCKS5 client returning live conn | both |
| `harness/singbox.go` | `StartSingBox` — one-shot child process | both |
| `harness/env.go` | `LoadFullEnv` — reads `.local/e2e.env` | `e2e_full` |
| `harness/surface.go` | `RequireKaringSurface`, `MaybeOpenVPNSurface` | `e2e_full` |
| `harness/httpsover.go` | `FetchHTTPS` — TLS+HTTP over a SOCKS-tunneled conn | `e2e_full` |

## Adding a new routing case

In `policy_test.go`:

1. Add a `routing.rules[]` entry to `buildE2EYAML` (or rely on an
   existing rule).
2. Append a `routingCase{name, host, port, expectedTag, expectedOutbound}`
   to the `cases` slice.

If the rule routes through a new client, add a fake stand-in:

```go
otherPort := harness.MustFreePort(t)
_ = harness.StartFakeSOCKS(t, "fake-other", otherPort, 2*time.Second)
```

…and a corresponding `clients.fake-other` entry in the YAML.

## Known gotchas

- `defaultDNSBlock()` in sbgen emits sing-box 1.12+ typed DNS server
  shape (`{type: local}`). The bundled `./sing-box/sing-box.exe` may
  pre-date that; the fixture patches `/dns` away to stay
  version-agnostic. The Layer-1 cases do not exercise DNS.
- The override patch replaces `/inbounds/0` (the generator's TUN)
  with a SOCKS inbound. `singbox.tun_interface` is still required by
  config validation, so the fixture sets a placeholder name that
  never reaches the OS.
- `holdOpen=2s` on each fake gives clash-api time to record the conn
  before its in-memory buffer reaps it. Increase if you see flaky
  "no clash-api conn record found" failures on a slow machine.
