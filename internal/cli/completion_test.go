// Tests of completion: what cvecat answers the scripts for bash, zsh and fish.
// How the shells use the answers takes a terminal, and is not tested here.

package cli

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// answer asks for the completion of a command line in a shell, given as its
// words. It returns the words offered, and the last line of the answer.
func answer(t *testing.T, client *fetch.Client, shell string, words ...string) (offered []string, then string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := (&app{stdout: bufio.NewWriter(&out), stderr: &errOut, fetch: client}).run(append([]string{completeCommand, shell}, words...))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if code != exitOK || errOut.Len() > 0 {
		t.Errorf("%q: exit code %d, stderr %q", words, code, errOut.String())
	}
	for _, l := range lines[:len(lines)-1] {
		word, _, ok := strings.Cut(l, "\t")
		if !ok || strings.ContainsRune(l, '\x1b') {
			t.Errorf("%q: malformed line %q", words, l)
		}
		offered = append(offered, word)
	}
	return offered, lines[len(lines)-1]
}

// fullCache returns a client whose cache has the lists that completion uses. Its
// site fails the test at any request.
func fullCache(t *testing.T) *fetch.Client {
	t.Helper()
	client := fakeSite(t, false)
	for _, args := range [][]string{{"pulse", "exploited_30d"}, {"pulse", "firehose"}, {"vendor"}, {"digest"}, {"search", "widget"}} {
		if code := (&app{stdout: bufio.NewWriter(io.Discard), stderr: io.Discard, fetch: client}).run(args); code != exitOK {
			t.Fatalf("%q: exit code %d", args, code)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("completion asked the site for %s", r.URL.Path)
	}))
	t.Cleanup(server.Close)
	client.BaseURL = server.URL
	return client
}

// TestCompleteWords checks what is offered at each kind of place in a command
// line, in bash, which gets only what fits. None of it may cause a request.
func TestCompleteWords(t *testing.T) {
	client := fullCache(t)
	for _, c := range []struct{ line, want string }{ // the words are split at "|"
		{"sc", "scan :"},
		{"nope|", ":"},
		{"version|", ":"},
		{"scan|--lab", "--label :"},
		{"scan|--label|", "Reported Confirmed Active Widespread :"},
		{"scan|--label|act", "Active :"}, // if nothing fits as typed, by any case
		{"scan|npm|p", "pacman pip :"},
		{"scan|npm|n", ":"}, // given already
		{"scan|--sbom|", ":files"},
		{"scan|--dir|", ":folders"},
		{"triage|", ":files"},
		{"triage|--fail|x", ":files"}, // a switch takes no value
		{"search|--format|=|js", "json :"},
		{"search|--limit|", ":"},
		{"status|--he", "--help :"},
		{"changes|--kind|kev,ti", "kev,tier :"},
		{"changes|--kind|tier,ti", ":"},
		{"vendor|red", "red-hat redis :"},
		{"vendor|old", ":"}, // goes by another name now
		{"digest|", "2099-01-04 2098-12-28 :"},
		{"show|CVE-2099", "CVE-2099-0001 :"},
		{"pulse|exp", "exploited_30d :"},
		{"pulse|exploited_30d|--sort|ri", "risk_score :"},
		{"pulse|exploited_30d|--date|", "first_reported cisa_kev :"},
		{"pulse|exploited_30d|--where|risk", "risk_score>= :nospace"},
		{"pulse|exploited_30d|--where|'label>=W", "label>=Widespread :"}, // quoted: one word
		{"pulse|exploited_30d|--where|\"vendor=", "vendor=Acme vendor==Evil[31m :"},
		{"pulse|not_cached|--sort|", ":"},
		{"completion|", "bash zsh fish :"},
		{"completion|fish|b", ":"},
	} {
		offered, then := answer(t, client, "bash", strings.Split(c.line, "|")...)
		if got := strings.Join(append(offered, then), " "); got != c.want {
			t.Errorf("%s: got %q, want %q", c.line, got, c.want)
		}
	}
}

// TestCompleteFilter checks that zsh and fish get everything that can stand at the
// cursor, whole words included, as they choose by the user's settings.
func TestCompleteFilter(t *testing.T) {
	client := fullCache(t)
	for _, shell := range []string{"zsh", "fish"} {
		if got, _ := answer(t, client, shell, "scan", "--label=wide"); !slices.Contains(got, "--label=Active") {
			t.Errorf("%s: got %q", shell, got)
		}
		if got, _ := answer(t, client, shell, ""); len(got) != len(commands()) {
			t.Errorf("%s: got %q", shell, got)
		}
	}
}

// TestCompleteEmptyCache checks that names from cve.cat are left out, silently,
// if nothing was downloaded yet, and that the rest works. The site is up, so an
// answer with names would mean that Tab made a request.
func TestCompleteEmptyCache(t *testing.T) {
	client := fakeSite(t, false)
	for _, words := range [][]string{{"vendor", "p"}, {"digest", "2"}, {"pulse", "exp"}, {"show", "CVE-2099"}, {"pulse", "exploited_30d", "--where", ""}} {
		if got, _ := answer(t, client, "fish", words...); len(got) > 0 {
			t.Errorf("%q: got %q", words, got)
		}
	}
	if got, _ := answer(t, client, "fish", "pulse", "--"); !slices.Contains(got, "--join") {
		t.Errorf("no flags without a cache: %q", got)
	}
}

// TestCompleteCommands checks that every command is in the help, and that
// completing it offers its flags rather than running it.
func TestCompleteCommands(t *testing.T) {
	client := fullCache(t)
	for _, c := range commands() {
		if !strings.Contains(usage, "\n  "+c.name+" ") {
			t.Errorf("the help lacks %s", c.name)
		}
		got, _ := answer(t, client, "zsh", c.name, "--")
		if takesNothing := c.name == "version" || c.name == "help"; slices.Contains(got, "--help") == takesNothing {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
}

// TestCompletionScripts checks that there is a script for each shell, which
// calls the command that answers it, and that other names are a mistake.
func TestCompletionScripts(t *testing.T) {
	for _, shell := range shells {
		code, out, _ := run(t, true, "completion", shell) // needs no site
		if code != exitOK || !strings.Contains(out, "command cvecat "+completeCommand+" "+shell+" ") || strings.Contains(out, "\r") {
			t.Errorf("%s: exit code %d, script:\n%s", shell, code, out)
		}
	}
	for _, args := range [][]string{{"completion"}, {"completion", "tcsh"}, {"completion", "zsh", "fish"}} {
		if code, out, stderr := run(t, true, args...); code != exitUsage || out != "" || !strings.Contains(stderr, "bash, zsh, fish") {
			t.Errorf("%q: exit code %d, stdout %q, stderr %q", args, code, out, stderr)
		}
	}
}

// TestRejoin checks that words bash took apart at "=" come back together.
func TestRejoin(t *testing.T) {
	for in, want := range map[string]string{
		"--format|=|js":   "--format=js",
		"--format|=":      "--format=",
		"--format|=|":     "--format=",
		"--where|'a>=b":   "--where|'a>=b",
		"a|--b|=|c|--d|e": "a|--b=c|--d|e",
		"scan|":           "scan|",
	} {
		if got := strings.Join(rejoin(strings.Split(in, "|")), "|"); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}
