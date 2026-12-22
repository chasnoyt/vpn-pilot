# cisco-login — Cisco Secure Client login for a `run_by: cli` client

`bin\cisco-login.exe` (the same commands: `watchdog.exe cisco-login …`) signs Cisco Secure Client /
AnyConnect in through `vpncli -s connect` with a saved password and TOTP secret, and handles the
gateway's **password-change form** on its own: when the gateway requires a new password, the tool
generates one, stores it, submits it and uses it from then on.

## Why it exists

A wrapper that feeds `vpncli` a fixed list of answers (username, password, code, `y`) breaks the day
the gateway asks something else. When a password is about to expire the gateway inserts a
"new password / verify password" form after the login; the fixed list then pushes the TOTP code and
`y` into it, the client answers "Passwords do not match", and every retry is one more failed login.

`cisco-login` answers **by the label of each prompt**, and only at the step where that prompt
belongs. A question it has no rule for ends the attempt with nothing sent.

| The gateway asks | The tool sends |
|---|---|
| username | `username` from the store |
| password (first time) | the stored password |
| second password / answer / code | a fresh TOTP code |
| new password, verify password | a generated password (saved to disk *before* it is sent) |
| accept the banner `[y/n]` | `y` |
| the username again, or anything unknown | nothing — the attempt stops |

## Setup

```powershell
bin\cisco-login.exe init --store D:\vpn\corp --host vpn.example.com --username jdoe
bin\cisco-login.exe set-password --store D:\vpn\corp      # hidden input
bin\cisco-login.exe set-totp --store D:\vpn\corp          # base32 or otpauth:// URI, hidden input
bin\cisco-login.exe totp --store D:\vpn\corp              # compare with the authenticator app
bin\cisco-login.exe status --store D:\vpn\corp            # what is stored; never prints a secret
```

Without `--store` the directory is `%LOCALAPPDATA%\vpn-pilot\cisco-login` (or
`$VPN_PILOT_CISCO_STORE`). One directory is one account. A directory written by the earlier
PowerShell tools (`config.json`, `pwd.dpapi`, `totp.dpapi`, `totp.json`) works unchanged — the file
formats are the same.

Then point the client at it in `config.yaml`:

```yaml
clients:
  corp:
    run_by: cli
    type: tunnel
    kind: cisco
    adapter: "Ethernet 2"            # Get-NetAdapter Name of the Cisco adapter
    cli: 'C:\vpn-pilot\bin\cisco-login.exe'
    connect_args: [connect, --store, 'D:\vpn\corp', --kill-ui, --detach]
    disconnect_args: [disconnect, --store, 'D:\vpn\corp']
    wait_for_up: 90s
```

`--detach` checks the state and the account guard, starts a hidden worker and returns at once; the
supervisor takes "up" from the adapter. `--kill-ui` ends the client GUI first: while it runs it holds
the connect capability and `vpncli connect` is refused.

## When the password is changed

1. The gateway shows the change form (expired, or "expires soon — enter a new one").
2. A random password is generated (`password_length`, default 20; all four character classes, no
   account name in it) and saved as `pwd.dpapi.pending`.
3. It is sent twice (new + verify). When the gateway goes on, the pending file becomes `pwd.dpapi`;
   the previous password stays as `pwd.dpapi.bak-<time>`.
4. A message box tells the person at the desktop (`"notify": "none"` turns it off), and the next
   connects print a `note:` line into the supervisor log until the password is copied.

```powershell
bin\cisco-login.exe password --copy --store D:\vpn\corp   # clipboard, emptied after 45 s
```

Everything else that uses the same account (mail on a phone, web sign-ins) needs the new password —
that is what the message box is for.

If the verdict is lost (crash or timeout right after the new password went out), nothing is lost: the
next attempt tries the current password, and if the gateway rejects it, the one after tries the
pending candidate. Whichever is accepted becomes the current one. Cost: one rejected login.

`"on_password_change": "stop"` in `config.json` turns generation off: the attempt stops at the form
and the client is held (exit 77) until a person sets a password (`set-password`) and restarts it.

## Account guard and exit codes

The tool never paces retries — the supervisor's failure policy does. It only protects the
account:

| Situation | Exit | Supervisor |
|---|---|---|
| connected, or a worker was started | 0 | waits for the adapter |
| 4 starts within 20 min (a start where the gateway accepted the login and only the tunnel failed is not counted) | 75 + `retry-after=<s>` | waits, not counted as a failure |
| 3 rejected logins within 30 min; change required with generation off | 77 | holds until `[n]` |
| store missing or incomplete; a prompt with no rule (foreground run) | 78 | holds until `[n]` |
| anything else | 1 | ordinary failure |

The start limit is there to catch rejections the tool did not recognize, so only starts with an
unclear or negative login verdict count. When the gateway went on to establish the session (login
accepted, no error, no password change waiting for its verdict) and the tunnel then failed, the
start is taken back and `login-last.log` says so: a flapping uplink cannot bring the account
closer to a lockout, and the supervisor paces those retries itself.

`login-last.log` in the store holds the sanitized transcript of the last attempt: every prompt label
and what kind of answer went to it, never a value. `login-state.json` holds the counters.

## `config.json`

```json
{
  "username": "jdoe",
  "host": "vpn.example.com",
  "group": "",
  "vpncli": "",
  "on_password_change": "generate",
  "password_length": 20,
  "notify": "dialog",
  "clock_url": "",
  "prompts": { "second": ["код из приложения"] }
}
```

- `vpncli` empty = the standard install directory.
- `clock_url`: the TOTP clock is the gateway's own HTTP `Date` (default `https://<host>/`); a local
  clock half a minute off is one whole TOTP step. `"local"` trusts the local clock.
- `prompts`: extra lower-case regular expressions per catalog key (`user`, `password`, `second`,
  `new`, `verify`, `yesno`, `group`, `connected`, `connecting`, `auth_error`, `ui_conflict`) for a
  gateway whose wording the built-in Russian/English catalog does not cover. When an attempt stops
  on an unknown prompt, the label is in `login-last.log` — add it here.

## Limits

- Secrets are DPAPI blobs of the **current Windows user**: the supervisor must run as that user. A
  service under LocalSystem cannot read them.
- Passwords are sent to `vpncli` as typed bytes: printable ASCII only.
- The password is never printed, by any command.
