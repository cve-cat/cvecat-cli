// Command cvecat answers questions from cve.cat's public vulnerability data
// (https://cve.cat) on the command line.
//
// This file is only the entry point. Everything else is under internal/: cli
// reads the command line and writes output, site knows cve.cat's files and
// what they mean, and fetch downloads and caches them.
package main

import (
	"os"

	"github.com/cve-cat/cvecat-cli/internal/cli"
)

// main hands the process's arguments and output streams to the cli package,
// and exits with the code it returns.
func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr)) // [0] is the program's own name
}
