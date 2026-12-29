<div align="center">

# VPN Pilot

**Connect a second VPN without breaking the first.**

Decide by domain, network, port or app which VPN carries the traffic.<br>
Your VPN clients stay installed and keep their own sign-in.

![Windows 10 and later](https://img.shields.io/badge/Windows-10%20and%20later-3b82f6?labelColor=16181d) ![Version 0.1.0, early](https://img.shields.io/badge/version-0.1.0%20early-d29922?labelColor=16181d) ![License GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-2ea44f?labelColor=16181d)

[Quick start](#quick-start) · [One file decides](#one-file-decides) · [Do you need it?](#do-you-need-it) · [Limits](#limits) · [User guide](USERGUIDE.md)

<img src="docs/assets/before-after.svg" width="100%" alt="Without VPN Pilot, the office VPN, the lab VPN and a local proxy all fight for one default route and DNS, and the last one to connect wins. With VPN Pilot, a policy sends *.corp.example to the office VPN, 10.20.0.0/16 to the lab VPN, chosen sites to the local proxy and everything else direct.">

</div>

## Does this sound familiar?

| What you see | What VPN Pilot does |
| --- | --- |
| You connect the lab VPN and the office wiki stops opening. | Routing and DNS have one owner. Office names stay with the office VPN, whichever client connected last. |
| The client says "connected", but nothing loads. | It probes through the tunnel itself and shows the tunnel as dead. Clients it starts are reconnected. |
| A VPN drops and its traffic leaves another way. | With `on_client_down: block`, that traffic is rejected until the VPN is back. |
| Internal names stop resolving after a reboot. | It puts the Windows NRPT rules you declared back in place. |
| Nobody can say which VPN a site is using. | It traces any URL and shows the DNS server, the rule and the exit. |

It also cleans up after a crash, switches between sets of clients, gives WSL2 the same routing through an optional HTTP bridge, and can run as a Windows service.

## When something breaks, it says what to do

<img src="docs/assets/dashboard.png" width="100%" alt="VPN Pilot dashboard: the office VPN and a local proxy are up, the lab VPN is down, and the panel &quot;Actions needed&quot; says to open OpenVPN GUI and connect the lab profile">

<sub>The real dashboard with demo data.</sub>

## Quick start

> [!IMPORTANT]
> VPN Pilot needs administrator rights and changes network settings while it runs. Read [what it changes in Windows](ARCHITECTURE.md#what-it-changes-in-windows) first.

You need 64-bit Windows 10 or later, Git, and the Go version pinned in [go.mod](go.mod). There is no prebuilt release yet.

Copy the repository address from the **Code** button on the project page, then run:

```powershell
git clone <repository-url> vpn-pilot
cd vpn-pilot
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\bin\start.ps1
```

The first start downloads the pinned sing-box build, verifies its SHA-256 and looks for installed VPN clients. All traffic stays direct until you choose otherwise.

Next: add your clients and rules with the [user guide](USERGUIDE.md).

## One file decides

```yaml
clients:
  office:
    run_by: user                  # you sign in as usual; the pilot watches the adapter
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
  work: [office, lab]
default_profile: work

routing:
  default: direct
  on_client_down: block           # reject instead of leaking when a tunnel is down
  rules:
    - match: { domain_suffix: [".corp.example"] }
      outbound: via:office
    - match: { ip_cidr: ["10.20.0.0/16"] }
      outbound: via:lab

dns:
  servers:
    - { tag: public, address: "1.1.1.1" }
    - { tag: office-dns, address: "10.1.1.1", via: office }
  rules:
    - { domain_suffix: [".corp.example"], server: office-dns }
```

[sing-box](https://github.com/SagerNet/sing-box) owns the virtual adapter, DNS and the default route. VPN Pilot writes its configuration, watches the VPN clients and repairs what it can. [config.example.yaml](config.example.yaml) explains every setting.

| Client | How VPN Pilot reaches it |
| --- | --- |
| Cisco Secure Client / AnyConnect, OpenVPN, AmneziaWG | Its Windows adapter |
| Karing, Hiddify, v2rayN, Throne, Happ | Its local SOCKS port |
| Any other client | A named adapter or a local SOCKS port |

## Do you need it?

**Yes, if** you run two or more VPN or proxy clients on one Windows machine, and different destinations must use different ones.

**No, if** one of these covers you:

| Simpler option | Enough when | Where it stops |
| --- | --- | --- |
| Split tunneling in the VPN client | You have one VPN and its administrator allows it | Each client knows only its own routes |
| `route add` and scripts | Destinations are a few fixed subnets | No domain rules; clients rewrite routes and DNS when they reconnect |
| A per-app proxy tool | Only some apps need a proxy | Does not coordinate tunnel adapters and split DNS |
| sing-box with your own config | You want full control and one stable setup | You watch the clients, Windows and the failures yourself |

VPN Pilot is not a VPN provider: it includes no servers.

## Limits

Version 0.1.0 is early. One person maintains it, without a support commitment.

- **IPv4 only.** If another adapter provides IPv6, that traffic is outside the policy. VPN Pilot reports it but does not reroute it.
- **Terminal interface.** Some hints and error messages are still in Russian.
- **Unsigned binaries.** SmartScreen may warn about the files you build.
- **Slow start under load.** On a heavily loaded machine, the first connection can take a minute or more.

## Documentation

- [User guide](USERGUIDE.md): clients, DNS, troubleshooting
- [Example configuration](config.example.yaml): every setting with an explanation
- [Architecture](ARCHITECTURE.md): who owns what, and what happens on failure
- [Cisco sign-in from the command line](docs/cisco-login.md)
- [Windows service and releases](docs/RELEASE.md)

## Contributing and license

Bug reports with the output of `watchdog check` are welcome. Remove private hostnames and addresses first. Please open an issue before writing code: contributions are accepted only by prior agreement, so that the project can also be licensed separately.

For a commercial license or paid help with a deployment, open an issue without confidential details and we will move to a private channel.

Copyright © 2026 the VPN Pilot authors. Licensed under [GPL-3.0-or-later](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md). VPN Pilot is an independent project and is not affiliated with sing-box or any VPN vendor.
