# Releasing vpn-pilot

One path produces a release, locally and in CI: `scripts/release.ps1`. The
tag-driven workflow (`.github/workflows/release.yml`) runs the same script,
then smoke-tests the result from the unpacked archive on a clean Windows
runner and creates a **draft** GitHub Release. A person reviews the draft and
publishes it.

## Sources of truth

| What | Where | Rule |
|---|---|---|
| Version | `VERSION` (SemVer `MAJOR.MINOR.PATCH[-pre]`) | The tag must be `v<VERSION>`; `build.ps1`, `release.ps1` and CI all read this file. |
| Go toolchain | `go.mod` `toolchain` line | A release build stops if `go env GOVERSION` differs. Bump it for every Go security release and re-run `govulncheck`. |
| sing-box | `internal/singboxpin/pin.json` | Version, archive SHA-256 and size, `sing-box.exe` SHA-256. The watchdog's first-run download, `scripts/fetch-singbox.ps1` and the packager all verify against it. The generator emits 1.11-only shapes, so moving the version needs generator work. Hashes come from an independent channel, never from a `.sha256` file next to the archive. |
| Archive contents | `scripts/release-files.txt` | Allowlist. The packager refuses any other file. |
| Personal-data content | External UTF-8 denylist (`-DenylistPath` / `VPN_PILOT_RELEASE_DENYLIST`) | Required. The packager scans staging text, paths and binary strings before creating the zip; a match fails the build. |

## What the archive contains

`vpn-pilot-<VERSION>-windows-amd64.zip`, one top-level folder:

- `bin/watchdog.exe` — built with `-trimpath`, CGO off, `-mod=readonly`, VCS stamping on; build number and time come from the commit, not the clock;
- `bin/sing-box/sing-box.exe` + `VERSION` + `LICENSE` + `SOURCE.txt` — the pinned upstream build, byte-identical (not re-signed); `SOURCE.txt` is the GPLv3 section 6 pointer to its Corresponding Source (the upstream tag) plus the pinned hashes;
- `bin/start.ps1`, `scripts/stop-watchdog.ps1`, `scripts/restart.ps1`, `scripts/install-service.ps1`, `scripts/uninstall-service.ps1`, `scripts/recover-karing-tun.ps1`;
- `config.example.yaml`, `README.md`, `USERGUIDE.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`;
- `ARCHITECTURE.md`, `go.mod`, `docs/RELEASE.md`, `docs/cisco-login.md`, `docs/site-packs.md`, `docs/assets/dashboard.png`, `site.example/site.json`;
- `RELEASE.json` (version, commit, Go toolchain, sing-box pin) and `SHA256SUMS.txt` (every file above).

Never included: `config.yaml` or any other local config, backups, logs,
`bin/builds/`, the dev tools (`sbgen-tool`, `diag-tool`, `snapshot-tool`,
`ownercheck`) and `scripts/doctor.ps1` (it reads the maintainer's failover
bridge). In a release the doctor is `watchdog check` and the TUI `[d]`.

Next to the zip: `SHA256SUMS.txt` for the release assets and two CycloneDX
SBOMs — `*.watchdog.cdx.json` and `*.sing-box.cdx.json` — each read from the build
info embedded in the shipped binary (linked modules, Go standard library, VCS stamp).
The workflow adds signed build-provenance and SBOM attestations for the zip.

## Cutting a release

1. Bump `VERSION`, commit, make sure `main` is green in CI.
2. Dry run locally (builds from a clean temporary local clone of `HEAD`, so local
   edits never leak in):

   ```powershell
   .\scripts\release.ps1 -DenylistPath <path-to-your-denylist.txt>   # or set VPN_PILOT_RELEASE_DENYLIST
   .\scripts\release-smoke.ps1 -Archive .\dist\vpn-pilot-<VERSION>-windows-amd64.zip -Sums .\dist\SHA256SUMS.txt -StaticOnly
   ```

   `-StaticOnly` stops after integrity, `watchdog version`, `watchdog init` and
   `watchdog check`. The full smoke test (Administrator start, doctor against
   the running stack, graceful stop, second start/stop) refuses to run while
   any `watchdog.exe` or `sing-box.exe` is running: the watchdog under test
   would kill a live instance (singleton) and take the machine's VPN down.
   Run the full test on a disposable machine or leave it to CI.
3. Tag and push: `git tag v<VERSION> && git push origin v<VERSION>`.
4. The workflow runs gate → build (+ attestations) → smoke → draft release.
   Review the draft (assets, notes, smoke logs artifact) and publish it.

For a dry run, select a ref when dispatching `release.yml`. The ref selected
in GitHub, or with `gh workflow run release.yml --ref <branch-or-tag>`, supplies
one commit SHA for CI, packaging, and smoke testing. Only a tag push creates
a draft release.

The denylist contains literal tokens, one per line (blank lines and `#`
comments are ignored). Keep it outside version control. Matching is
case-sensitive with letter/digit/underscore boundaries; add relevant case
variants explicitly. This avoids substring false positives in Go Unicode
tables. Text and binaries are read as UTF-8 and UTF-16 (both byte orders and
alignments). Reports contain only the file and denylist line number, never
the token or matched content. Missing/empty lists fail before a build starts.
CI obtains the list from the `RELEASE_PERSONAL_DENYLIST` repository secret;
it must be configured before the first release run.

This gate checks the staged archive against known tokens. It does not prove
that the list is complete, inspect Git history, scan compressed content, or
replace a review of the source and its history. Regression checks:
`task test:scripts` (also run in CI under Windows PowerShell 5.1 and PowerShell 7).

## Verifying a download

```powershell
Get-FileHash .\vpn-pilot-<VERSION>-windows-amd64.zip -Algorithm SHA256   # compare with SHA256SUMS.txt
gh attestation verify .\vpn-pilot-<VERSION>-windows-amd64.zip --repo <owner>/<repo>
```

After unpacking, `bin\watchdog.exe version` prints the version, commit and Go
toolchain; `RELEASE.json` and the inner `SHA256SUMS.txt` describe every file.
The binaries are not Authenticode-signed yet, so SmartScreen may warn on
first start.

## Installing as a Windows service

The service runs as LocalSystem and executes what its config names, so every
binary and the config must be writable by administrators only:

```powershell
Expand-Archive .\vpn-pilot-<VERSION>-windows-amd64.zip 'C:\Program Files\'
Rename-Item 'C:\Program Files\vpn-pilot-<VERSION>-windows-amd64' 'vpn-pilot'
cd 'C:\Program Files\vpn-pilot'
.\bin\watchdog.exe init --config .\config.yaml
.\scripts\install-service.ps1 -BinaryPath .\bin\watchdog.exe -ConfigPath .\config.yaml -WorkingDir . -SecureAcl
```

`install-service.ps1` runs `watchdog check --config <cfg> --service` before it
registers anything and refuses on any finding. The service repeats the same
check at every start and refuses to run as LocalSystem when a binary, the
config, a `run_by: master`/`cli` client binary or a directory above one of
them can be changed by a non-administrator. `-SecureAcl` locks the install
folder down (SYSTEM + Administrators full control, Users read & execute) and
refuses to touch a git working tree.

## Notes

- Artifact attestations need a public repository (or GitHub Enterprise Cloud
  for a private one).
- WinGet and Scoop manifests come after the archive layout is stable; both
  must point at the same GitHub Release asset and SHA-256, never at a build of
  their own.
