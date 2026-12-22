# Working on VPN Pilot

VPN Pilot is a Windows routing supervisor. sing-box is the single owner of TUN, DNS and routing. Clients are underlays consumed through their adapters or local proxy ports. See [ARCHITECTURE.md](ARCHITECTURE.md) and [the example config](config.example.yaml).

- Keep activator start asynchronous. A client waiting for credentials or an adapter must not delay sing-box.
- Keep retry and freeze policy in activators. The process runner runs a child once.
- Publish immutable config snapshots and send lifecycle state through the bus StateBoard.
- Keep generated sing-box settings compatible with the pinned binary. A change that affects DNS, fail-closed behavior or profile switching needs the corresponding invariant and schema checks.
- Use PowerShell-compatible scripts on Windows and avoid spawning PowerShell in high-frequency observation loops.
- Use RFC 5737 addresses and `*.example` names in fixtures. Keep real deployments in local config and optional site packs.

Run `task build`, `go vet ./...` and `go test ./...`. Use `task test:scripts` for launcher checks and `task test:e2e:singbox` against the pinned sing-box release for generator changes.
