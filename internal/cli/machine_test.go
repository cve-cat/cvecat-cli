// Tests that need something real around them: a machine to scan, or a shell.
// They skip themselves where it is missing.

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// machineEnv tells TestScanThisMachine what to expect here: the package manager,
// how many packages it has, and the version of the source package openssl, as in
// "dpkg 78 3.5.4-1". CI sets it in container images that never change.
const machineEnv = "CVECAT_TEST_MACHINE"

// TestScanThisMachine scans the machine it runs on, and checks that every package
// is read. The site is made up and says that every OpenSSL is affected. As images
// hold OpenSSL's libraries under other names, finding it also proves that source
// packages are read.
func TestScanThisMachine(t *testing.T) {
	want := os.Getenv(machineEnv)
	if want == "" {
		t.Skip(machineEnv + " is not set")
	}
	client := serve(t, map[string]string{
		"/v1/affected.json": `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","records":[{"id":"CVE-2099-0001","affected":[
			{"source":"cvelist","vendor":"OpenSSL","product":"OpenSSL","ranges":[{"scheme":"generic","introduced":"0","fixed":"999"}],"parse_ok":true}]}]}`,
		"/v1/signals.json": `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","signals":[{"id":"CVE-2099-0001","risk":91,"label":"Active"}]}`,
		"/v1/index.json":   `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","summaries":[]}`,
	}, false)
	manager, _, _ := strings.Cut(want, " ")
	code, out, stderr := runWith(client, nil, "", "scan", manager, "--fail", "--format", "json")
	var report struct {
		Sources []struct {
			Manager  string
			Packages int
		}
		Results []struct{ Package, Version, Status string }
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Sources) != 1 || len(report.Results) != 1 {
		t.Fatalf("exit code %d, stderr %q, output:\n%s", code, stderr, out)
	}
	got := fmt.Sprintf("%s %d %s", report.Sources[0].Manager, report.Sources[0].Packages, report.Results[0].Version)
	if got != want || code != exitMatch || report.Results[0].Status != "affected" {
		t.Errorf("exit code %d, got %q, want %q; output:\n%s", code, got, want, out)
	}
}

// TestShellScripts runs the completion scripts in those of the shells that are
// installed, with a stand-in for cvecat that always gives the same answer. macOS
// has a bash so old that this is worth a test of its own.
func TestShellScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	dir := t.TempDir()
	answer := "#!/bin/sh\nprintf 'risk_score>=\\tRisk\\n:nospace\\n'\n"
	if err := os.WriteFile(filepath.Join(dir, "cvecat"), []byte(answer), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, shell := range []struct {
		name, script string // the script runs with the completion script as its first argument
		args         []string
		want         string
	}{
		// What bash does on Tab: set these variables, call the function, and use
		// what it left behind. Outside quotes ">" has to be escaped.
		{"bash", `source "$1"; COMP_WORDS=(cvecat pulse x --where risk); COMP_CWORD=4; _cvecat; printf '%s\n' "${COMPREPLY[@]}"`,
			[]string{"--norc", "-c"}, `risk_score\>=`},
		{"fish", `source $argv[1]; complete -C "cvecat pulse x --where risk"`, []string{"--no-config", "-c"}, "risk_score>=\tRisk"},
		// zsh completes only at a prompt, so this checks no more than the syntax.
		{"zsh", `zsh -n "$1" && echo fine`, []string{"-f", "-c"}, "fine"},
	} {
		t.Run(shell.name, func(t *testing.T) {
			path, err := exec.LookPath(shell.name)
			if err != nil {
				t.Skip("not installed")
			}
			args := append(shell.args, shell.script)
			if shell.name != "fish" { // the others count the first as $0
				args = append(args, shell.name)
			}
			cmd := exec.Command(path, append(args, "completion/cvecat."+shell.name)...)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "HOME="+dir)
			out, err := cmd.CombinedOutput()
			if got := strings.TrimSpace(string(out)); err != nil || got != shell.want {
				t.Errorf("%v, got %q, want %q", err, got, shell.want)
			}
		})
	}
}
