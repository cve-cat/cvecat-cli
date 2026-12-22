package cli

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // a prefix; "" means stdout must be empty
		wantStderr string // a substring; "" means stderr must be empty
	}{
		{"version", []string{"version"}, 0, "cvecat-cli " + Version + " (", ""},
		{"version flag", []string{"--version"}, 0, "cvecat-cli " + Version + " (", ""},
		{"version with an argument", []string{"version", "x"}, 2, "", "takes no arguments"},
		{"help", []string{"help"}, 0, "cvecat-cli answers", ""},
		{"no command", nil, 2, "", "Usage:"},
		{"unknown command", []string{"nope"}, 2, "", `unknown command "nope"`},
	}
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

func TestCommitFrom(t *testing.T) {
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "0123456789abcdef0123"}
	dirty := debug.BuildSetting{Key: "vcs.modified", Value: "true"}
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
