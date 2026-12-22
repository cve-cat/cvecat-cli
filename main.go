// Command cvecat-cli answers questions from cve.cat's public vulnerability
// data (https://cve.cat) on the command line.
package main

import (
	"os"

	"github.com/cve-cat/cvecat-cli/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
