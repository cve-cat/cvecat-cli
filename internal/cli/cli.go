// Package cli reads the command line and runs the command it names.
package cli

import (
	"fmt"
	"io"
)

// Exit codes. Scripts depend on these, so a meaning never changes once
// released.
const (
	exitOK    = 0
	exitUsage = 2
)

const usage = `cvecat-cli answers questions from cve.cat's public vulnerability data.

Usage:
  cvecat-cli <command>

Commands:
  version    Print the version and what this binary was built from
  help       Print this help
`

// Run runs one command and returns the process's exit code. Results go to
// stdout and everything else to stderr, so that stdout can be piped.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	name, rest := args[0], args[1:]
	switch name {
	case "version", "--version", "-version":
		if len(rest) > 0 {
			return usageError(stderr, "version takes no arguments")
		}
		fmt.Fprintln(stdout, versionLine())
		return exitOK
	case "help", "--help", "-help", "-h":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		return usageError(stderr, fmt.Sprintf("unknown command %q", name))
	}
}

func usageError(stderr io.Writer, msg string) int {
	fmt.Fprintf(stderr, "cvecat-cli: %s\nRun \"cvecat-cli help\" for the commands.\n", msg)
	return exitUsage
}
