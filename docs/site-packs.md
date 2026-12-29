# Site packs and local configuration

Keep routing policy in your installation's `config.yaml`. Create it with `watchdog init` or adapt [config.example.yaml](../config.example.yaml). Keep client credentials with the vendor client or in protected files required by its CLI.

A site pack supplies deployment-specific values for optional scripts. Copy [site.example/site.json](../site.example/site.json) to `site.local/site.json`, or point `VPN_PILOT_SITE` at an external private directory. Replace documentation values before running a script that reads them.

| Site data | Consumers |
| --- | --- |
| `corp_dns_server`, `corp_test_name` | Optional OpenVPN recovery, `scripts/dev-recover-openvpn.ps1` |
| `ui_language` | Default interface language of a local build, `en` or `ru`. Without it the build is English. |
| `build_simplewall_hook` | Optional script called after a developer build |
| `doctor_bridge_task_name`, `doctor_bridge_task_path`, `doctor_bridge_log_dir`, `doctor_bridge_daemonctl` | Diagnostics for an optional external bridge. Log paths can use Windows environment variables such as `%LOCALAPPDATA%`. |
| `denylist.txt` | Optional source checks, one sensitive literal per line |
