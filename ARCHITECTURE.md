# Architecture

VPN Pilot is a supervisor around one routing owner. sing-box holds the virtual adapter (TUN), DNS and the default route. VPN clients are *underlays*: exits that sing-box reaches through a Windows adapter or a local SOCKS port. The supervisor generates the sing-box configuration, watches every part, and reports or repairs what breaks.

## Ownership

| Question | Owner | Mechanism |
| --- | --- | --- |
| Where does traffic go? | VPN Pilot | YAML policy rendered into sing-box rules |
| Is the exit healthy? | The VPN client; VPN Pilot observes | Adapter, port and data-plane checks |
| Does a session survive a dropped path? | The endpoints | Outside this project; use tools such as mosh or tmux |

When a competing client takes the default route, the supervisor raises an alert and leaves the decision to you. Acting on it requires either a key press in the Control tab or the opt-in `supervisor.route_arbitration: active`.

### What it changes in Windows

While running, VPN Pilot by default:

- creates and removes its own virtual adapter and routes;
- disables Karing's own TUN adapter when a Karing client is in the active profile, plus any adapter listed in `supervisor.tun_guard.extra_adapters`, and enables them again on exit;
- clears leftover DNS servers from client adapters that are disconnected;
- adds tunnel domains to the current user's proxy exceptions, so that browsers do not send them to a local proxy;
- keeps the NRPT rules declared in the configuration in place. NRPT rules and proxy exceptions remain after exit.

Only when the configuration asks for it, VPN Pilot also:

- keeps one Windows Firewall rule, `vpn-pilot-killswitch`, for routing rules marked `killswitch: true`. The rule deliberately remains after exit;
- writes a marked block to the Windows hosts file for `host_fallback.names` while DNS does not answer for them, and removes it on recovery and on exit.

### Choosing an exit

Classify traffic by how reliable it has to be, and never send traffic that must stay up through a best-effort path. Some exits are unstable by nature: a proxy client may switch servers and reset connections even though its local port stays open. Routing cannot fix that, but it can keep important traffic away from it.

- **Management** (SSH to your own servers): list the hosts in `singbox.admin_bypass_hosts`. They bypass the virtual adapter, so neither an exit failure nor a sing-box restart affects them.
- **Internal resources**: through the matching VPN tunnel, together with their DNS.
- **General traffic**: direct or through a proxy, where an occasional reconnect is acceptable.

## Components

| Package | Responsibility |
| --- | --- |
| `cmd/watchdog` | Commands, startup sequence, wiring |
| `internal/config` | YAML schema, defaults, migration, validation |
| `internal/sbgen` | YAML policy to sing-box JSON |
| `internal/orchestrator` | Lifecycle, profile switching, fail-closed routing, route ownership |
| `internal/activator` | How each client is brought up, watched and retried |
| `internal/process` | Runs one child process once; adapter and port watchers |
| `internal/doctor` | Checks a configuration against the live system |
| `internal/probe`, `internal/routediag` | Traces, live connections, route and DNS snapshots |
| `internal/tunnelhealth`, `internal/uplink`, `internal/egress` | Is the tunnel, the uplink and the public exit really working? |
| `internal/nrptguard`, `internal/proxyguard`, `internal/wintunguard` | Keep Windows DNS policy, proxy exceptions and adapters consistent |
| `internal/killswitch`, `internal/hostpin` | Optional firewall rule for protected networks; hosts-file fallback while DNS is down |
| `internal/journal`, `internal/recovery` | Record reversible changes and undo them after a crash |
| `internal/leakwatch`, `internal/egressbridge` | Detect loopback bypasses; HTTP bridge for WSL and proxy-aware apps |
| `internal/ui`, `internal/wizard`, `internal/routingmaster` | Dashboard, configuration editor, route editor |
| `internal/i18n` | English and Russian interface text |

Data flows one way: components publish events and log lines on a bus, and the UI reads them. Control flows the other way: the UI sends commands to the orchestrator. Current state, alerts included, lives on a latest-wins board, so a dropped event cannot leave the UI with stale state.

## Lifecycle

1. Load and validate the configuration, undo leftovers of a crashed session, run the doctor.
2. Start all clients of the active profile without waiting for them. A client that needs a person to sign in must not delay sing-box.
3. Generate the sing-box configuration, check that its ports are free, start sing-box.
4. Watch everything. Restart what the supervisor owns; for the rest, tell the user what to do.
5. On shutdown, first end the tunnel sessions that the supervisor started, so that they never fall back to the raw uplink. Then stop sing-box, then the remaining clients in reverse order.

A generator error or a persistent port conflict puts sing-box into `ConfigError`: it stays stopped until the cause is fixed, and clients keep running.

## Clients

`type` describes how sing-box reaches a client: `tunnel` binds to a Windows adapter, `proxy` connects to a local SOCKS port. `kind` is only a hint for diagnostics and presets.

`run_by` describes who starts it:

- `user`: a person signs in through the native app; the supervisor watches the adapter or port.
- `cli`: the supervisor runs a connect command, then waits for the adapter or port. A successful exit code alone does not count as connected.
- `master`: the supervisor runs the program and restarts it when it fails.

Too many failures within `supervisor.restart_window` freeze a client. A frozen client is retried at growing intervals or by hand; the rest of the stack keeps running.

"Up" means that the adapter or port is available. Whether traffic really crosses a tunnel is a separate verdict, based on probes pinned to that adapter. For clients that the supervisor starts itself, a confirmed dead tunnel triggers a reconnect (`supervisor.tunnel_recovery`).

## Generated configuration

In `auto` mode (the default) the YAML file is the source of truth. The generator is deterministic: the same input gives the same JSON apart from the header line, so a diff shows a real policy change. Settings that the schema does not cover go through `singbox.overrides`, as appended entries or RFC 6902 patches. In `manual` mode you own the sing-box JSON, and the supervisor only runs it.

Rules are evaluated in order, first match wins. Built-in DNS protection comes before user rules, and user rules come before the bypass learned for VPN client endpoints.

The sing-box version is pinned in `internal/singboxpin/pin.json` with its hashes. Generated output is tested against that exact build.

## When a client is down

With `routing.on_client_down: pass` (the default) routes keep pointing at the dead client and connections fail. With `block`, each client has a selector that the supervisor flips to reject after two confirming checks and back on recovery. `clients.<name>.on_down` can name another exit and DNS server instead. A direct fallback is deliberately not offered, because it would send private traffic out in the open.

## Crash recovery

Adapters that the supervisor disables are recorded in a journal. After a crash, the next start or `watchdog recover` re-enables what was left disabled and removes stale routes. Recovery refuses to run while another instance is alive. `scripts/install-recovery-task.ps1` can run it at boot.

## Diagnostics

- `watchdog check` runs the doctor without starting anything.
- Trace predicts the DNS server, rule and exit for a URL from the policy, then verifies them with real requests.
- Connections shows live flows with the rule and exit that sing-box chose.
- Probes only observe. They never change a client's state or block startup.
