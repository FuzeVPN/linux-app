// SPDX-License-Identifier: MPL-2.0

// Command fuzevpn controls FuzeVPN from a terminal. It runs with the rights
// of the user and talks to the fuzevpnd service for everything privileged.
package main

import (
	"os"

	"github.com/FuzeVPN/linux-app/daemon/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.New(version).Run(os.Args[1:]))
}
