# VPN Pilot

**The policy-routing layer Windows is missing.** Run several VPN clients on one Windows machine and decide, by domain, network, port or app, which of them carries the traffic.

![VPN Pilot dashboard: two clients up, one down, and the action needed to fix it](docs/assets/dashboard.png)

<sub>The real dashboard with demo data.</sub>

## The problem

Every VPN client behaves as if it were the only one. Connect the office VPN, a lab OpenVPN and a local proxy, and they compete for the same default route, the same DNS settings and the same interface metrics. The last one to connect wins. Internal names stop resolving, private traffic takes a detour through the office, or a dropped tunnel quietly lets its traffic out another way.

Windows picks a route by destination prefix and metric. It has no place where you can write "`*.corp.example` goes through the office VPN, the lab subnet through OpenVPN, everything else direct" and have that stay true while clients from different vendors connect, drop and reconnect.

VPN Pilot is that place.

## How it works

One component, [sing-box](https://github.com/SagerNet/sing-box), owns the virtual adapter, DNS and the default route. Your VPN clients stay installed and keep their own sign-in. They stop competing and become exits that a routing policy can point to.

```mermaid
flowchart LR
  apps[Your apps] --> core["Virtual adapter + DNS<br/>(sing-box)"]
  core -->|"*.corp.example"| corp[Office VPN]
  core -->|"10.20.0.0/16"| lab[Lab OpenVPN]
  core -->|"chosen sites"| proxy[Local SOCKS proxy]
  core -->|"everything else"| direct[Direct]
  pilot[VPN Pilot] -. "generates config, supervises" .-> core
  pilot -. "watches" .-> corp
  pilot -. "watches" .-> lab
  pilot -. "watches" .-> proxy
```

The policy is one YAML file:

```yaml
clients:
  corp:
    run_by: user                  # you sign in as usual, the pilot watches the adapter
    type: tunnel
    kind: cisco
    adapter: "Cisco AnyConnect"
  lab:
    run_by: user
    type: tunnel
    kind: openvpn
    adapter: "OpenVPN Lab"
    adapter_watcher: true         # OpenVPN keeps its adapter after disconnect

profiles:
  work: [corp, lab]
default_profile: work

routing:
  default: direct
  on_client_down: block           # reject instead of leaking when a tunnel is down
  rules:
    - match: { domain_suffix: [".corp.example"] }
      outbound: via:corp
    - match: { ip_cidr: ["10.20.0.0/16"] }
      outbound: via:lab

dns:
  servers:
    - { tag: public, address: "1.1.1.1" }
    - { tag: corp-dns, address: "10.1.1.1", via: corp }
  rules:
    - { domain_suffix: [".corp.example"], server: corp-dns }
```

## What you get

- **One policy for all clients.** Match by domain, IP range, port, process or rule set. Each rule sends traffic to a tunnel, a local proxy, direct, or nowhere.
- **Split DNS that holds.** Internal names go to internal resolvers through the right tunnel. Windows NRPT rules are restored after a reboot and corrected when they drift.
- **Fail closed when you ask for it.** With `on_client_down: block`, traffic meant for a dead tunnel is rejected. A client can also name another exit as its fallback.
- **Dead tunnels get noticed.** An adapter can be "up" while nothing passes through it. VPN Pilot probes the tunnel itself and reconnects the clients it starts itself.
- **It tells you what is wrong.** The dashboard shows what is down and what to do about it. `watchdog check` validates the setup before start, and a trace explains which rule, DNS server and exit a given URL uses.
- **It cleans up after itself.** Adapter changes are journaled, so they can be undone after a crash or power loss.
- **Profiles.** Switch between client sets, optionally without restarting the virtual adapter.
- **WSL and services.** An optional HTTP bridge gives WSL2 the same routing. VPN Pilot can also run as a Windows service.

It works with Cisco Secure Client / AnyConnect, OpenVPN, AmneziaWG, any other client that creates a named adapter, and any app that exposes a local SOCKS port.

## Why not something simpler?

| Option | Good when | Where it stops |
| --- | --- | --- |
| Split tunneling inside the VPN client | You have one VPN and its administrator allows it | Each client knows only its own routes |
| `route add`, metrics and scripts | Destinations are a few fixed subnets | No domain rules; clients rewrite routes and DNS when they reconnect |
| A per-app proxy tool | You only need to send some apps to a proxy | Does not coordinate tunnel adapters and split DNS |
| sing-box with a hand-written config | You want full control and one stable setup | You watch the clients, the Windows side and the failures yourself |

You probably do **not** need VPN Pilot if a single VPN with working split tunneling covers you, if you are looking for a VPN provider (it includes no servers), or if you are not on Windows.

## Quick start

You need 64-bit Windows 10 or later, administrator rights, Git, and the Go version pinned in [go.mod](go.mod). There is no prebuilt release yet, so build from source:

```powershell
git clone <repository-url> vpn-pilot
cd vpn-pilot
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\bin\start.ps1
```

The first start downloads the pinned sing-box build and verifies its SHA-256. The setup screen then looks for installed VPN clients. All traffic stays direct until you choose otherwise.

Next: the [user guide](USERGUIDE.md) for clients, DNS and troubleshooting, and [config.example.yaml](config.example.yaml) for every setting with an explanation.

## Status and limits

Version 0.1.0: early, maintained by one person, provided without a support commitment.

- The interface is a terminal dashboard. Some hints and error messages are still in Russian.
- The virtual adapter carries IPv4 only. If another adapter provides IPv6, that traffic is outside the policy; VPN Pilot reports it but does not reroute it.
- It needs administrator rights and changes network settings while it runs. See [what it changes](ARCHITECTURE.md#what-it-changes-in-windows).
- Binaries you build are unsigned, so SmartScreen may warn.
- On a heavily loaded machine, startup checks can delay the first connection by a minute or more.

## Documentation

- [User guide](USERGUIDE.md)
- [Example configuration](config.example.yaml)
- [Cisco sign-in from the command line](docs/cisco-login.md)
- [Architecture](ARCHITECTURE.md)
- [Releases and Windows service](docs/RELEASE.md)

## Contributing and licensing

Bug reports with the output of `watchdog check` are welcome. Remove private hostnames and addresses first. Please open an issue before writing code: contributions are accepted only by prior agreement, so that the project can also be licensed separately.

For a commercial license or paid help with a deployment, open an issue without confidential details and we will move to a private channel.

Copyright © 2026 the VPN Pilot authors. Licensed under [GPL-3.0-or-later](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md). VPN Pilot is an independent project and is not affiliated with sing-box or any VPN vendor.
