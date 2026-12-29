# VPN Pilot user guide

## Startup and configuration

`bin\start.ps1` starts the interactive supervisor with elevation. The startup picker distinguishes the **Routing config** (a YAML file) and **Client profile** (an entry under `profiles` in the selected file). Name a routing config for its egress policy and a client profile for its client set.

```powershell
.\bin\start.ps1
.\bin\watchdog.exe init --config .\config.yaml
.\bin\watchdog.exe check --config .\config.yaml
.\bin\watchdog.exe --headless --config .\config.yaml
```

Use `init` to create a new configuration without the TUI. Adapt the [configuration example](config.example.yaml) to declare clients, profiles and policy. In `auto` mode the YAML is the policy and the supervisor generates the effective sing-box configuration. In `manual` mode you supply sing-box JSON and the supervisor reads it.

### Interface language

The interface is in English by default. For Russian, start with `-Language ru`, or set `VPN_PILOT_LANG` for the current PowerShell session:

```powershell
.\bin\start.ps1 -Language ru
$env:VPN_PILOT_LANG = 'ru'
.\bin\watchdog.exe --lang ru check --config .\config.yaml
```

An explicit option takes precedence over the variable. Profile names, your own hints and messages from Windows or VPN clients are shown as they are. If you build from source, `ui_language` in a [site pack](docs/site-packs.md) sets the default of that build.

## Choose a client definition

| Setting | Values and purpose |
| --- | --- |
| `type` | `tunnel` uses a named Windows adapter. `proxy` uses a local listening port. |
| `kind` | Optional client identity for diagnostics and discovery presets. |
| `run_by` | `user` lets you sign in and connect in the native app. `cli` invokes a configured command. `master` runs a background executable under the supervisor. |

Use split routing for native tunnel underlays so sing-box can remain the routing owner. For proxy applications, enable their local proxy and use its advertised port. In the dashboard, inspect the detected adapter or listener if the client shows as unavailable. For account login, use the original client or your environment's existing authentication flow. See [Cisco CLI setup](docs/cisco-login.md) for the optional command-line integration.

## Routing and DNS

The [YAML example](config.example.yaml) documents `routing`, `access_groups`, DNS servers and optional NRPT rules. A typical arrangement sends resources under a corporate domain through its tunnel and sends general traffic direct or through a local proxy. Give split-DNS domains a resolver reachable over the matching route. Configure a client-down policy where required and verify both the normal exit and the result when an underlay is down.

Two optional settings cover the time when the policy itself is not running or DNS fails:

- `killswitch: true` on a routing rule keeps one Windows Firewall rule that lets the rule's IPv4 networks leave only through the sing-box adapter. The rule stays in place when VPN Pilot stops or crashes. It goes away when no rule in the active configuration asks for it.
- `host_fallback.names` keeps the listed HTTPS names reachable at their last known address while DNS does not answer for them. VPN Pilot writes a marked block to the Windows hosts file and removes it when DNS recovers or the program stops.

## Diagnostics

- Run `watchdog check --config <file>` for doctor findings before startup.
- Open the Diagnose and Control tabs to inspect routing ownership, adapters, ports and DNS.
- Open the Connections tab for active traffic, and press `t` to trace a destination.
- Read `bin\watchdog.log` for startup and recovery details. Its location is configurable.
- Quit with `q` in the dashboard or use `scripts\stop-watchdog.ps1` for a graceful stop.

### WSL egress

If `watchdog check` reports `wsl.egress`, WSL applications that support HTTP proxies can use the Windows egress bridge. Set `egress_bridge.allow_from` to the detected WSL subnet before using a listener reachable from WSL. Follow the Control view's WSL integration checklist for the subnet-scoped Windows firewall rule and the proxy settings inside the distro. Verify with an HTTPS request from WSL and check the matching connection in Diagnose.

### TUN TCP dead

If names resolve but TCP connections time out, use the TUN TCP finding to inspect the adapter's Windows firewall profile. In auto mode, `singbox.tun_stack: mixed` keeps redirected TCP in sing-box. After changing the setting, restart the routing owner from the Control view and repeat the TCP check. An application with HTTP proxy support can use the egress bridge while you diagnose the TUN.

### Proxy bypass

If `watchdog check` reports `proxy.bypass`, add the listed tunnel bootstrap endpoints to the Windows proxy exceptions under Internet Options → Connections → LAN settings → Advanced. Keep the existing exceptions. VPN Pilot also adds the entries while it is running. Run `watchdog check` again to verify the result.

## Configuration errors

The supervisor refuses to start with an invalid configuration and names the section below that applies.

### Config not found

The file is missing or cannot be read. Run `watchdog init --config .\config.yaml`, or copy [config.example.yaml](config.example.yaml) to `config.yaml` and edit it. A relative path is resolved from the current directory.

### YAML parse error

The message includes the line number. The usual causes are a tab used for indentation, a wrong indent or an unclosed quote. YAML allows only spaces for indentation.

### Singbox path

The sing-box executable was not found. The message shows the full path that was checked. Run `scripts\fetch-singbox.ps1 -Destination .\bin\sing-box` to download and verify the pinned build, or set `singbox.path` to an absolute path. When the setting is empty, VPN Pilot looks for the bundled copy.

### Singbox config mode

`singbox.config_mode` accepts `auto` (recommended) or `manual`. `manual` also requires `singbox.config`, the path to your own sing-box JSON.

### Singbox TUN interface

In `auto` mode `singbox.tun_interface` names the virtual adapter. Any name that no other adapter uses will do; the example configuration has a suitable default.

### Singbox effective path

In `auto` mode `singbox.effective_path` is the file that receives the generated sing-box JSON. The default is `./sing-box/sing-box.effective.json`. The file is overwritten on every start, so do not edit it.

## Windows service

Install an unattended configuration with [the service scripts](docs/RELEASE.md#installing-as-a-windows-service). Verify it first with `watchdog check --config <file> --service`. Clients that require a desktop login remain externally managed. A service configuration and any credential files it uses belong in the installation's protected directory.

Optional local maintenance scripts and hooks use a separate [site pack](docs/site-packs.md).
