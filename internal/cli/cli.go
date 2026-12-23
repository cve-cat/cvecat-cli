// Package cli reads the command line and runs the command it names.
//
// This file holds what all commands share: choosing the command, exit codes,
// errors, the connection to cve.cat and reading flags. Each command is in a
// file of its own (show.go, search.go, check.go, scan.go, triage.go,
// changes.go, pulse.go, vendor.go, digest.go, status.go, completion.go,
// version.go); text.go helps them print.
package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
	"github.com/cve-cat/cvecat-cli/internal/inventory"
	"github.com/cve-cat/cvecat-cli/internal/site"
)

// Exit codes. Scripts depend on these, so a meaning never changes once
// released. "Found something" must stay distinct from "went wrong", and only
// counts as a failure where the user asked for that.
const (
	exitOK          = 0 // done, even when a search matched nothing
	exitMatch       = 1 // --fail was given, and something matched
	exitUsage       = 2 // the command line is wrong; also what most Unix tools use
	exitUnavailable = 3 // cve.cat could not be asked, so there is no answer
	exitNotFound    = 4 // cve.cat answered, and has no such record
	exitFailure     = 5 // anything else, such as output that cannot be written
)

// usage is what "cvecat help" prints. Keep its exit codes in step with the
// constants above and with the README.
const usage = `cvecat answers questions from cve.cat's public vulnerability data.

Usage:
  cvecat <command> [flags]

Commands:
  search      Find vulnerabilities by word, vendor, date, severity, exploitation
  check NAME [VERSION]
              Check one product or package version for known-exploited and
              other notable vulnerabilities
  scan [MANAGER...]
              Check the packages installed here: pacman, dpkg, rpm, apk, npm, pip.
              Or those in an SBOM
  triage FILE...
              Show which findings of a scanner's report are being exploited
  changes     Show what got worse lately, or since a job last asked
  pulse [METRIC]
              Show cve.cat's measurements: newly exploited, risk by vendor, time
              to exploitation. Filter, join, and write CSV
  vendor [NAME]
              Show what is new for one vendor
  digest [WEEK]
              Show cve.cat's weekly digest
  show ID...  Show everything cve.cat has on one or more vulnerabilities
  status      Show whether cve.cat answers, how old its data is, and the cache
  completion bash|zsh|fish
              Print a script that completes commands and flags in your shell
  version     Print the version and what this binary was built from
  help        Print this help

"cvecat <command> -h" lists a command's flags.

Exit codes:
  0  done
  1  something was found or listed, and --fail was given
  2  the command line is wrong
  3  cve.cat could not be reached or asked, and no recent copy is cached
  4  cve.cat has no record of an ID, or no such vendor or digest
  5  something else failed

Downloaded files are kept in your temporary folder and asked for again after
five minutes at the earliest. Set CVECAT_CACHE_DIR to keep them elsewhere.
`

// userAgent names the program to cve.cat, so that its operator can tell this
// traffic apart and find the source. It says nothing about the user.
const userAgent = "cvecat-cli/" + Version + " (+https://github.com/cve-cat/cvecat-cli)"

// app is the state of one run of the program. It exists so that tests can run
// a command with their own output streams, clock and site.
type app struct {
	stdout *bufio.Writer   // results; buffered, and flushed once by run
	stderr io.Writer       // warnings and errors
	fetch  *fetch.Client   // made by connect; tests set it
	stdin  io.Reader       // for commands that read a list
	host   *inventory.Host // the machine to scan; nil for this one, tests set it
	help   func()          // prints the current command's help; set by flags

	// flagSet is set while completing a command line. It gets the flags of the
	// command being typed, which then does nothing else; see parse.
	flagSet **flag.FlagSet

	noBundledCerts bool // set by the flag of that name, which every command has
}

// Run runs the command that args (without the program's name) asks for, and
// returns the process's exit code. Results go to stdout and everything else to
// stderr, so that stdout can be piped.
func Run(args []string, stdout, stderr io.Writer) int {
	return (&app{stdin: os.Stdin, stdout: bufio.NewWriter(stdout), stderr: stderr}).run(args)
}

// run runs one command, writes out what it printed, and returns the exit code.
// It is apart from Run so that tests can set up the app first.
func (a *app) run(args []string) int {
	code := a.dispatch(args)
	// bufio.Writer remembers the first error of any write, so this one check
	// covers all of a command's output, such as a full disk behind a redirect.
	if err := a.stdout.Flush(); err != nil {
		a.log("could not write the output: %v", err)
		return exitFailure
	}
	return code
}

// dispatch picks the command that the first argument names, gives it the other
// arguments, and returns its exit code.
func (a *app) dispatch(args []string) int {
	// Without a command the help goes to stderr, with an error code: a script
	// that lost its arguments must not take the help for a result.
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage)
		return exitUsage
	}
	name, rest := args[0], args[1:]
	// People try these as flags out of habit, so both spellings work.
	switch name {
	case "--version", "-version":
		name = "version"
	case "--help", "-help", "-h":
		name = "help"
	case completeCommand:
		return a.complete(rest)
	}
	for _, c := range commands() {
		if c.name == name {
			return c.run(a, rest)
		}
	}
	return a.usageError("unknown command %q", name)
}

// command is one of the program's commands.
type command struct {
	name  string
	about string // for completion, next to the name
	run   func(a *app, args []string) int
}

// commands returns all commands, in the order that completion offers them. It is
// a function because the table names functions that use the table.
func commands() []command {
	return []command{
		{"search", "Find vulnerabilities", (*app).search},
		{"check", "Check one product or package version", (*app).check},
		{"scan", "Check the packages installed here, or in an SBOM", (*app).scan},
		{"triage", "Show which of a scanner's findings are exploited", (*app).triage},
		{"changes", "Show what got worse lately", (*app).changes},
		{"pulse", "Show cve.cat's measurements", (*app).pulse},
		{"vendor", "Show what is new for one vendor", (*app).vendor},
		{"digest", "Show the weekly digest", (*app).digest},
		{"show", "Show everything about a vulnerability", (*app).show},
		{"status", "Show whether cve.cat answers, and the cache", (*app).status},
		{"completion", "Print the completion script for a shell", (*app).completion},
		{"version", "Print the version", func(a *app, args []string) int {
			if len(args) > 0 {
				return a.usageError("version takes no arguments")
			}
			fmt.Fprintln(a.stdout, versionLine())
			return exitOK
		}},
		{"help", "Print the help", func(a *app, args []string) int {
			fmt.Fprint(a.stdout, usage)
			return exitOK
		}},
	}
}

// log writes one line to stderr, prefixed with the program's name, given a
// format and arguments as for fmt.Sprintf. The text is cleaned, as errors can
// quote what a server sent.
func (a *app) log(format string, args ...any) {
	fmt.Fprintf(a.stderr, "cvecat: %s\n", clean(fmt.Sprintf(format, args...)))
}

// usageError reports a mistake on the command line, given a format and
// arguments as for fmt.Sprintf, and returns the exit code for it.
func (a *app) usageError(format string, args ...any) int {
	a.log(format, args...)
	fmt.Fprintln(a.stderr, `Run "cvecat help" for the commands.`)
	return exitUsage
}

// failed reports an error that ended a command, and returns the exit code that
// fits it.
func (a *app) failed(err error) int {
	a.log("%v", err)
	return exitCode(err)
}

// exitCode returns the exit code that fits an error.
func exitCode(err error) int {
	var un *fetch.Unavailable
	// The first case covers every way of having no answer. A script must be
	// able to tell that from "no such record".
	switch {
	case errors.As(err, &un), errors.Is(err, fetch.ErrPaused), errors.Is(err, fetch.ErrNoState):
		return exitUnavailable
	case errors.Is(err, fetch.ErrNotFound):
		return exitNotFound
	}
	return exitFailure
}

// now returns the current time, from the fetch client's clock where there is
// one, because that is the clock tests set.
func (a *app) now() time.Time {
	if a.fetch != nil {
		return a.fetch.Now()
	}
	return time.Now()
}

// connect returns access to cve.cat, through the cache where there is one.
// Call it after the flags are parsed, since they affect the connection.
func (a *app) connect() *site.Site {
	// Tests have put in a client for their own server by now.
	if a.fetch == nil {
		// Going on without a cache is slower but still gives right answers, so
		// it is worth a warning and not an error.
		cache, err := fetch.OpenCache()
		if err != nil {
			a.log("no cache folder, so every run downloads what it needs: %v", err)
		} else {
			// Likewise: a file that cannot be cached was still downloaded.
			cache.OnError = func(err error) { a.log("could not write to the cache: %v", err) }
		}
		a.fetch = fetch.New(site.BaseURL, userAgent, cache, !a.noBundledCerts)
	}
	// The site package has no output of its own; this passes on its warnings,
	// such as that data comes from an old copy.
	return &site.Site{Fetch: a.fetch, Warn: func(msg string) { a.log("warning: %s", msg) }}
}

// flags starts the flag set of a command that uses cve.cat, with the flags all
// of those share. synopsis is what follows "cvecat" on the command's usage
// line, and about is the text below it. It also sets a.help to print both,
// with the flags.
func (a *app) flags(synopsis, about string) *flag.FlagSet {
	fs := flag.NewFlagSet(synopsis, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.Usage = func() {} // parse prints it, and only when asked
	fs.BoolVar(&a.noBundledCerts, "no-bundled-certs", false,
		"trust only the system's certificates, and fail if it has none")
	// Kept for parse to call when it meets -h. The flags are listed when this
	// runs, so those the command adds later are included.
	a.help = func() {
		fmt.Fprintf(a.stdout, "Usage: cvecat %s\n\n%s\n\nFlags:\n", synopsis, about)
		// Print each flag in turn. The flag package can do this itself, but
		// writes "-flag" where the examples have "--flag", and does not wrap.
		fs.VisitAll(func(f *flag.Flag) {
			// UnquoteUsage takes the placeholder out of a flag's text: the
			// word in `backquotes`, such as DATE.
			value, about := flag.UnquoteUsage(f)
			// "default false" on every switch would be noise.
			if f.DefValue != "" && f.DefValue != "false" {
				about += " (default " + f.DefValue + ")"
			}
			fmt.Fprintf(a.stdout, "  %s\n", strings.TrimSpace("--"+f.Name+" "+value))
			wrap(a.stdout, "      ", about)
		})
	}
	return fs
}

// parse reads args into fs and returns the arguments that are not flags. Flags
// may stand anywhere, before or after those. When done is true the command is
// over (after -h, or a mistake), and should return code.
func (a *app) parse(fs *flag.FlagSet, args []string) (rest []string, code int, done bool) {
	// Completion only wants to know the flags. Every command defines them right
	// before it calls this, and must do nothing else before.
	if a.flagSet != nil {
		*a.flagSet = fs
		return nil, exitOK, true
	}
	// The flag package stops at the first argument that is not a flag. So set
	// that one aside and start again behind it, until none are left.
	for {
		err := fs.Parse(args)
		if errors.Is(err, flag.ErrHelp) {
			a.help()
			return nil, exitOK, true
		}
		if err != nil {
			// The flag package has said why.
			fmt.Fprintln(a.stderr, `Add -h to the command for its flags.`)
			return nil, exitUsage, true
		}
		// What the flag package did not read: the first other argument, and
		// all after it.
		left := fs.Args()
		// Or it stopped because of "--", which it swallows. By convention,
		// everything after that is an argument, even with a dash in front.
		if used := len(args) - len(left); used > 0 && args[used-1] == "--" {
			return append(rest, left...), 0, false
		}
		if len(left) == 0 {
			return rest, 0, false
		}
		rest = append(rest, left[0])
		args = left[1:]
	}
}

// choice is the value of a flag that takes one of a few words. It implements
// flag.Value, so that a wrong word is refused while parsing.
type choice struct {
	value   string   // the word given, or the default
	allowed []string // the words to choose from, in the order help lists them
}

// formatFlag adds a command's --format flag to fs and returns its value.
// allowed are the formats the command can write, the default first.
func formatFlag(fs *flag.FlagSet, allowed ...string) *choice {
	return choiceFlag(fs, "format", "output `format`", allowed...)
}

// choiceFlag adds a flag that takes one of the allowed words to fs, and
// returns its value. The first word is the default; when that is "", about has
// to say what leaving the flag out means. The words are added to about.
func choiceFlag(fs *flag.FlagSet, name, about string, allowed ...string) *choice {
	c := &choice{value: allowed[0], allowed: allowed}
	// "" only stands for "not given". It is not a word to offer or accept.
	if allowed[0] == "" {
		c.allowed = allowed[1:]
	}
	fs.Var(c, name, about+": "+strings.Join(c.allowed, ", "))
	return c
}

// Words returns the words to choose from, for completion.
func (c *choice) Words() []string { return c.allowed }

// String returns the current word. The flag package also calls it to learn the
// default, for the help text.
func (c *choice) String() string { return c.value }

// Set takes the word given on the command line, or returns an error that lists
// the allowed ones.
func (c *choice) Set(s string) error {
	for _, a := range c.allowed {
		if s == a {
			c.value = s
			return nil
		}
	}
	return fmt.Errorf("must be one of %s", strings.Join(c.allowed, ", "))
}
