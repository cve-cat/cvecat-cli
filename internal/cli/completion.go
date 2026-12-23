// Completion of command lines in bash, zsh and fish. "cvecat completion SHELL"
// prints a small script for the shell. The script calls this program again, with
// the hidden command "__complete" and the words typed so far, and shows what
// it answers. So all knowledge about commands and flags stays in one place.
//
// Names that come from cve.cat, such as metrics and vendors, are only offered
// if they are in the cache: pressing Tab never makes a request.

package cli

import (
	"embed"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
	"github.com/cve-cat/cvecat-cli/internal/inventory"
	"github.com/cve-cat/cvecat-cli/internal/site"
)

// completionScripts has a script for each shell, named after it.
//
//go:embed completion
var completionScripts embed.FS

// shells are the shells there is a script for.
var shells = []string{"bash", "zsh", "fish"}

// completeCommand is the command the scripts call. Its arguments are the shell's
// name and the words of the command line behind "cvecat", up to the one with
// the cursor, which can be empty.
const completeCommand = "__complete"

// completionAbout is the text of "cvecat completion -h" between the usage line
// and the flags.
const completionAbout = `Print a script that makes your shell complete commands, flags and their values
when you press Tab. cvecat must be in a folder of your PATH.

fish:
  cvecat completion fish > ~/.config/fish/completions/cvecat.fish

zsh, into any folder of your $fpath, before compinit runs:
  cvecat completion zsh > ~/.zfunc/_cvecat
or in ~/.zshrc, after compinit:
  source <(cvecat completion zsh)

bash, with the bash-completion package:
  cvecat completion bash > ~/.local/share/bash-completion/completions/cvecat
or in ~/.bashrc:
  source <(cvecat completion bash)

Metrics, vendors and IDs are completed from files that other commands have
downloaded. Tab itself never makes a request.`

// completion runs the completion command with the arguments after its name, and
// returns the exit code.
func (a *app) completion(args []string) int {
	fs := a.flags("completion bash|zsh|fish", completionAbout)
	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(args) != 1 || !slices.Contains(shells, args[0]) {
		return a.usageError(`completion needs the name of a shell: %s; "cvecat completion -h" says how to install it`, strings.Join(shells, ", "))
	}
	script, err := completionScripts.ReadFile("completion/cvecat." + args[0])
	if err != nil {
		return a.failed(err)
	}
	a.stdout.Write(script)
	return exitOK
}

// What a script has to do besides offering the suggestions. It is always the
// last line of an answer.
const (
	thenNothing = ":"
	thenNoSpace = ":nospace" // the word goes on, so add no space after it
	thenFiles   = ":files"   // complete names of files
	thenFolders = ":folders"
)

// suggestion is a word to offer, and a few words about it.
type suggestion struct{ word, about string }

// suggestions is an answer to a script.
type suggestions struct {
	list []suggestion
	then string // one of the above
}

// add adds words that need no explanation.
func (s *suggestions) add(words ...string) {
	for _, w := range words {
		s.list = append(s.list, suggestion{word: w})
	}
}

// complete answers a completion script: one suggestion per line, with a tab
// before the text about it, and what else to do in the last line. Whatever goes
// wrong, it prints no error, which would end up in the middle of the prompt.
func (a *app) complete(args []string) int {
	if len(args) < 2 {
		return exitUsage
	}
	a.stderr = io.Discard
	shell, words := args[0], args[1:]
	last := words[len(words)-1] // as the shell sees it
	if shell == "bash" {
		words = rejoin(words)
	}
	current := unquote(words[len(words)-1])
	answer := a.suggest(words[:len(words)-1], current)

	// zsh and fish pick those that fit by themselves, by the user's settings,
	// which can allow matches in the middle of a word. bash wants a final list.
	if shell == "bash" {
		answer.list = startingWith(answer.list, current)
		// If bash took the word apart, it replaces only what follows the "=".
		// Inside quotes it does not, and replaces all of it.
		if i := strings.LastIndex(current, "="); i >= 0 && (last == "=" || !strings.Contains(last, "=")) {
			for n := range answer.list {
				answer.list[n].word = strings.TrimPrefix(answer.list[n].word, current[:i+1])
			}
		}
	}
	for _, s := range answer.list {
		// Names from cve.cat are data, and must not break the form of the answer.
		fmt.Fprintf(a.stdout, "%s\t%s\n", clean(s.word), shorten(clean(s.about)))
	}
	fmt.Fprintln(a.stdout, answer.then)
	return exitOK
}

// startingWith returns the suggestions that start with a text. Only if there is
// none does it ignore case, so that "act" finds "Active".
func startingWith(list []suggestion, start string) []suggestion {
	var exact, loose []suggestion
	for _, s := range list {
		if strings.HasPrefix(s.word, start) {
			exact = append(exact, s)
		} else if len(s.word) >= len(start) && strings.EqualFold(s.word[:len(start)], start) {
			loose = append(loose, s)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return loose
}

// rejoin puts together what bash takes apart: for bash, "=" is a word of its
// own, so "--format=js" arrives as three.
func rejoin(words []string) []string {
	var whole []string
	glue := false // the word before was a "="
	for _, w := range words {
		n := len(whole)
		if (glue || strings.Trim(w, "=") == "" && w != "") && n > 0 {
			whole[n-1] += w
		} else {
			whole = append(whole, w)
		}
		glue = strings.HasSuffix(w, "=") && strings.Trim(w, "=") == ""
	}
	return whole
}

// unquote returns the word with the cursor without the marks that shells need.
// The word is not finished, so a quote can be open.
func unquote(word string) string {
	word = strings.TrimLeft(word, `"'`)
	return strings.TrimRight(strings.ReplaceAll(word, `\`, ""), `"'`)
}

// shorten returns a flag's explanation cut to what fits beside it.
func shorten(s string) string {
	const most = 64
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	s = string([]rune(s)[:most-3])
	if i := strings.LastIndex(s, " "); i > 0 { // not in the middle of a word
		s = s[:i]
	}
	return strings.TrimRight(s, " ,;:(") + "..."
}

// line is a command line that is being typed, taken apart.
type line struct {
	command string
	fs      *flag.FlagSet
	args    []string            // the arguments so far that are not flags
	given   map[string][]string // the flags so far, with their values
	current string              // the word with the cursor, or the part of it to complete
}

// suggest returns what can stand at the cursor, given the words before it and
// the word it is in.
func (a *app) suggest(before []string, current string) suggestions {
	if len(before) == 0 {
		s := suggestions{then: thenNothing}
		for _, c := range commands() {
			s.list = append(s.list, suggestion{c.name, c.about})
		}
		return s
	}
	l := line{command: before[0], given: map[string][]string{}, current: current}
	// Let the command define its flags. parse then ends it before it does
	// anything.
	a.flagSet = &l.fs
	i := slices.IndexFunc(commands(), func(c command) bool { return c.name == l.command })
	if i < 0 || l.command == "version" || l.command == "help" { // these take nothing
		return suggestions{then: thenNothing}
	}
	commands()[i].run(a, nil)
	a.flagSet = nil

	// Go through the words before the cursor, as parse would.
	var open *flag.Flag // a flag whose value has to follow
	onlyArgs := false   // after "--"
	for _, word := range before[1:] {
		word = unquote(word)
		switch {
		case open != nil:
			l.given[open.Name] = append(l.given[open.Name], word)
			open = nil
		case onlyArgs || !strings.HasPrefix(word, "-") || word == "-":
			l.args = append(l.args, word)
		case word == "--":
			onlyArgs = true
		default:
			name, value, hasValue := strings.Cut(strings.TrimLeft(word, "-"), "=")
			f := l.fs.Lookup(name)
			if f != nil && !hasValue && !isSwitch(f) {
				open = f
			} else {
				l.given[name] = append(l.given[name], value)
			}
		}
	}
	if open != nil {
		return a.suggestValue(&l, open)
	}
	if onlyArgs || !strings.HasPrefix(current, "-") || current == "-" && l.command == "triage" {
		s := a.suggestArg(&l)
		// Where nothing else can be offered, show which flags there are.
		if len(s.list) == 0 && s.then == thenNothing && current == "" && !onlyArgs {
			return l.suggestFlags()
		}
		return s
	}
	// The value in the same word: "--format=js".
	if name, value, ok := strings.Cut(strings.TrimLeft(current, "-"), "="); ok {
		f := l.fs.Lookup(name)
		if f == nil {
			return suggestions{then: thenNothing}
		}
		l.current = value
		s := a.suggestValue(&l, f)
		prefixed(&s, current[:len(current)-len(value)])
		return s
	}
	return l.suggestFlags()
}

// isSwitch reports whether a flag takes no value.
func isSwitch(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// prefixed puts a text in front of all suggestions: the part of the word that is
// done.
func prefixed(s *suggestions, prefix string) {
	for i := range s.list {
		s.list[i].word = prefix + s.list[i].word
	}
}

// repeatable are the flags that can be given more than once.
var repeatable = []string{"where", "join", "columns", "kind"}

// suggestFlags returns the flags that can still be added.
func (l *line) suggestFlags() suggestions {
	s := suggestions{then: thenNothing}
	l.fs.VisitAll(func(f *flag.Flag) {
		if l.given[f.Name] == nil || slices.Contains(repeatable, f.Name) {
			_, about := flag.UnquoteUsage(f)
			s.list = append(s.list, suggestion{"--" + f.Name, about})
		}
	})
	s.list = append(s.list, suggestion{"--help", "print the help of this command"})
	return s
}

// suggestValue returns the values of a flag, as far as they are known.
func (a *app) suggestValue(l *line, f *flag.Flag) suggestions {
	s := suggestions{then: thenNothing}
	if v, ok := f.Value.(interface{ Words() []string }); ok {
		s.add(v.Words()...)
		return s
	}
	// The word that help shows for the value also says what it is.
	switch placeholder, _ := flag.UnquoteUsage(f); placeholder {
	case "file":
		s.then = thenFiles
		return s
	case "folder":
		s.then = thenFolders
		return s
	case "DATE":
		s.list = []suggestion{{"1d", "since yesterday"}, {"7d", "7 days ago"}, {"30d", "30 days ago"}, {"90d", "90 days ago"}}
		if f.Name == "since" {
			s.list = append([]suggestion{{"24h", "the last 24 hours"}}, s.list...)
		}
		return s
	}
	switch f.Name {
	case "year":
		s.list = []suggestion{{"all", "every year"}}
	case "ecosystem":
		s.add("PyPI", "npm", "Maven", "Go", "crates.io", "RubyGems", "NuGet", "Packagist", "Hex", "Pub")
	case "kind":
		s.add(site.ChangeKinds...)
		l.commaList(&s)
	case "vendor":
		// The slugs do for these two. search goes by the products' names.
		if l.command == "changes" || l.command == "check" {
			s = a.suggestVendors()
			if l.command == "changes" {
				l.commaList(&s)
			}
		}
	case "join":
		s = a.suggestMetrics()
		s.add(site.JoinTables...)
		l.commaList(&s)
	case "columns", "sort", "date", "where":
		m := a.metric(l)
		if m == nil {
			break
		}
		if f.Name == "where" {
			return suggestCondition(m, l.current)
		}
		for _, c := range m.Columns {
			if f.Name != "date" || m.Kind(c.Key) == site.KindDate {
				s.list = append(s.list, suggestion{c.Key, c.Label})
			}
		}
		if f.Name == "columns" {
			l.commaList(&s)
		}
	}
	return s
}

// commaList changes the suggestions for a flag that takes several values: those
// already in the word go in front, and are not offered again.
func (l *line) commaList(s *suggestions) {
	i := strings.LastIndex(l.current, ",")
	done := strings.Split(l.current[:max(i, 0)], ",")
	s.list = slices.DeleteFunc(s.list, func(s suggestion) bool { return slices.Contains(done, s.word) })
	prefixed(s, l.current[:i+1])
}

// operators has the comparison to offer for each kind of column. There are more,
// but one of these is what most people want.
var operators = map[site.Kind]string{
	site.KindNumber: ">=", site.KindDate: ">=", site.KindBool: "=true", site.KindText: "=", site.KindEmpty: "=",
}

// suggestCondition returns how a condition of --where can go on: first a column
// and a comparison, then the values the column has.
func suggestCondition(m *site.Metric, current string) suggestions {
	s := suggestions{then: thenNoSpace}
	if c, err := site.ParseCondition(current); err == nil {
		s.then = thenNothing
		if m.Has(c.Key) && m.Kind(c.Key) == site.KindText && !strings.Contains(c.Op, "~") {
			s.add(m.Values(c.Key, 40)...) // more would be no help
			prefixed(&s, current[:strings.LastIndexAny(current[:len(current)-len(c.Value)], "=<>")+1])
		}
		return s
	}
	for _, c := range m.Columns {
		s.list = append(s.list, suggestion{c.Key + operators[m.Kind(c.Key)], c.Label})
	}
	return s
}

// suggestArg returns what can stand at the cursor as an argument.
func (a *app) suggestArg(l *line) suggestions {
	s := suggestions{then: thenNothing}
	switch l.command {
	case "scan":
		for _, m := range inventory.Managers {
			if !slices.Contains(l.args, m) {
				s.add(m)
			}
		}
	case "triage":
		s.then = thenFiles
	case "completion":
		if len(l.args) == 0 {
			s.add(shells...)
		}
	case "pulse":
		if len(l.args) == 0 {
			return a.suggestMetrics()
		}
	case "vendor":
		if len(l.args) == 0 {
			return a.suggestVendors()
		}
	case "digest":
		if len(l.args) == 0 {
			digests, _ := a.offline().Digests() // empty if there is no copy, as for all below
			for _, d := range digests {
				s.list = append(s.list, suggestion{d.Week, d.Subject})
			}
		}
	case "show", "changes":
		// Only on request: a thousand IDs are no help to someone who wants to
		// see the flags.
		if len(l.current) < 3 {
			break
		}
		headlines, _ := a.offline().Headlines()
		for _, h := range headlines {
			if !slices.Contains(l.args, h.ID) {
				s.list = append(s.list, suggestion{h.ID, h.Headline})
			}
		}
	}
	return s
}

// suggestMetrics returns the Pulse metrics.
func (a *app) suggestMetrics() suggestions {
	s := suggestions{then: thenNothing}
	metrics, _, _ := a.offline().Metrics()
	for _, m := range metrics {
		s.list = append(s.list, suggestion{m.ID, m.Title})
	}
	return s
}

// suggestVendors returns the vendors, by their slugs, which need no quotes.
func (a *app) suggestVendors() suggestions {
	s := suggestions{then: thenNothing}
	vendors, _, _ := a.offline().Vendors()
	for _, v := range vendors {
		if v.SameAs == "" {
			s.list = append(s.list, suggestion{v.Slug, v.Name})
		}
	}
	return s
}

// metric returns the metric on the command line with everything joined to it,
// or nil if it is not in the cache.
func (a *app) metric(l *line) *site.Metric {
	if len(l.args) == 0 {
		return nil
	}
	s := a.offline()
	m, err := s.Metric(metricID(l.args[0]))
	if err != nil {
		return nil
	}
	for _, names := range l.given["join"] {
		for name := range strings.SplitSeq(names, ",") {
			s.Join(m, metricID(name)) // a table that is missing only means fewer columns
		}
	}
	return m
}

// offline returns access to the files in the cache, and to nothing else.
func (a *app) offline() *site.Site {
	if a.fetch == nil {
		cache, err := fetch.OpenCache()
		if err != nil {
			cache = nil // which holds nothing
		}
		a.fetch = fetch.New(site.BaseURL, userAgent, cache, true)
	}
	a.fetch.Offline = true
	return &site.Site{Fetch: a.fetch, Warn: func(string) {}}
}
