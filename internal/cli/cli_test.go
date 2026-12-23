// Tests of the command line itself: choosing commands, exit codes, and what
// goes to stdout or stderr. None of them needs the site. The tests of each
// command are in files of their own.

package cli

import (
	"bytes"
	"os"
	"runtime/debug"
	"strings"
	"testing"
)

// TestRun runs whole command lines and checks the exit code and both streams.
// Scripts rely on all three.
func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // a prefix; "" means stdout must be empty
		wantStderr string // a substring; "" means stderr must be empty
	}{
		{"version", []string{"version"}, 0, "cvecat " + Version + " (", ""},
		{"version flag", []string{"--version"}, 0, "cvecat " + Version + " (", ""},
		{"version with an argument", []string{"version", "x"}, 2, "", "takes no arguments"},
		{"help", []string{"help"}, 0, "cvecat answers", ""},
		{"no command", nil, 2, "", "Usage:"},
		{"unknown command", []string{"nope"}, 2, "", `unknown command "nope"`},
		{"command help", []string{"show", "-h"}, 0, "Usage: cvecat show", ""},
		{"show without an ID", []string{"show"}, 2, "", "at least one ID"},
		{"show with a bad ID", []string{"show", "CVE-2024-1", "CVE-2024-3400"}, 2, "", `"CVE-2024-1" is not`},
		{"bad format", []string{"show", "CVE-2024-3400", "--format", "xml"}, 2, "", "must be one of text, json, csv"},
		{"unknown flag", []string{"status", "--nope"}, 2, "", "not defined"},
	}
	// An empty wantStdout or wantStderr is a check too: that nothing is
	// printed there.
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Errorf("exit code %d, want %d", code, tt.wantCode)
			}
			if got := stdout.String(); !strings.HasPrefix(got, tt.wantStdout) || (tt.wantStdout == "" && got != "") {
				t.Errorf("stdout %q, want it to start with %q", got, tt.wantStdout)
			}
			if got := stderr.String(); !strings.Contains(got, tt.wantStderr) || (tt.wantStderr == "" && got != "") {
				t.Errorf("stderr %q, want it to contain %q", got, tt.wantStderr)
			}
		})
	}
}

// TestReadmeVersion checks that the README's download commands are for this
// version, as they are copied and run.
func TestReadmeVersion(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nversion=" + Version + " ", "cvecat-" + Version + "-linux-amd64.tar.gz", "cvecat-" + Version + "-windows-amd64.zip"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("the README lacks %q", want)
		}
	}
}

// TestCommitFrom checks how the git commit is worded, including that a build
// from changed source says so.
func TestCommitFrom(t *testing.T) {
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "0123456789abcdef0123"}
	dirty := debug.BuildSetting{Key: "vcs.modified", Value: "true"}
	// From what should come out to what Go recorded.
	for want, settings := range map[string][]debug.BuildSetting{
		"unknown":               nil,
		"0123456789ab":          {rev},
		"0123456789ab-modified": {rev, dirty},
	} {
		if got := commitFrom(settings); got != want {
			t.Errorf("commitFrom(%v) = %q, want %q", settings, got, want)
		}
	}
}
