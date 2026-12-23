// Command squall is a modern authorized-use multi-vector DoS stress tester:
// HTTP/3 over QUIC, HTTP/2 Rapid Reset, HTTP/1.1, raw TCP SYN, UDP
// reflection presets and a mixed application-layer mode, with a built-in
// local lab target (squall lab).
package main

import (
	"os"

	"github.com/giuskywalkerxyz/squall/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
