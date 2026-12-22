// cisco-login -- sign Cisco Secure Client (AnyConnect) in through vpncli for a
// run_by=cli client: saved password, TOTP and the gateway's password-change
// form, answered by prompt label. See internal/ciscologin and docs/cisco-login.md.
//
// The same commands are available as `watchdog.exe cisco-login ...`; this
// separate binary needs no elevation, which matters for the commands a person
// runs (set-password, password --copy, status).
package main

import (
	"os"

	"singbox-watchdog/internal/ciscologin"
)

func main() {
	os.Exit(ciscologin.Main(nil, os.Args[1:], os.Stdout, os.Stderr))
}
