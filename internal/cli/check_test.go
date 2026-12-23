// Tests of the check command: which version gets compared, what the output says
// about it, and the formats. The rules for versions are tested in the packages
// affected and version. The fake site is in show_test.go, and its product index
// is that of the affected package's tests.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

// TestCheckText checks what a person has to be told: the fix, what was left
// out, how a distribution's version was read, and that nothing is an all-clear.
func TestCheckText(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
		not  string // must not be in the output
	}{
		{"affected", []string{"sudo", "1.9.15"},
			[]string{"CVE-2024-0003        affected       91 Active      yes  1.9.17p1", "Sudo project Sudo: >= 1.9.14", "1 vulnerability."}, "Distributions"},
		{"unaffected is only counted", []string{"sudo", "1.8.20"},
			[]string{"0 vulnerabilities.", "Not shown: 1 whose source states", "--all"}, "CVE-"},
		{"unaffected with --all", []string{"sudo", "1.8.20", "--all"},
			[]string{"CVE-2024-0003        unaffected"}, "Not shown"},
		{"unknown is explained", []string{"sudo", "1.9.17"},
			[]string{"check by hand", "cannot be compared"}, ""},
		{"no version", []string{"sudo"}, []string{"CVE-2024-0003        -"}, "Not shown"},
		{"filtered", []string{"django", "4.2.1", "--exploited"}, []string{"Not shown: 1 that did not pass the filters"}, "CVE-"},
		{"Debian version", []string{"sudo", "1.9.15p5-3+deb13u1", "--distro", "deb"},
			[]string{"affected", "upstream version 1.9.15p5.", "may be fixed already"}, ""},
		{"purl of a distribution", []string{"pkg:rpm/redhat/sudo@1.9.15-2.el9"},
			[]string{"affected", "upstream version 1.9.15."}, ""},
		{"purl", []string{"pkg:pypi/Django@4.2.1"}, []string{"CVE-2024-0004        affected", "4.2.17"}, "Distributions"},
		{"argument over purl version", []string{"pkg:pypi/django@4.2.1", "4.2.17"}, []string{"0 vulnerabilities."}, "CVE-"},
		// As a pre-release of 5.10.231 this would count as affected.
		{"uname -r", []string{"linux", "5.10.231-45-generic"},
			[]string{"0 vulnerabilities.", "upstream version 5.10.231."}, "CVE-"},
		{"kernel pre-release", []string{"linux", "5.10.231-rc1"}, []string{"CVE-2024-0001        affected"}, "Distributions"},
		{"no match", []string{"widget"},
			[]string{"not an all-clear", "Widget Server (Acme Corp)", "Checked against 7 vulnerabilities"}, "CVE-"},
		{"no match for a subpackage", []string{"sudo-devel"}, []string{"--strip-suffixes also tries sudo."}, "CVE-"},
		{"subpackage", []string{"sudo-devel", "--strip-suffixes"}, []string{"CVE-2024-0003", "this subpackage has the affected code"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, stderr := run(t, false, append([]string{"check"}, tt.args...)...)
			if code != 0 || stderr != "" {
				t.Fatalf("exit code %d, stderr %q", code, stderr)
			}
			// Compare without line breaks, which fall where the text wraps.
			flat := strings.ReplaceAll(out, "\n", " ")
			for _, want := range tt.want {
				if !strings.Contains(flat, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
			if tt.not != "" && strings.Contains(out, tt.not) {
				t.Errorf("the output has %q:\n%s", tt.not, out)
			}
		})
	}
}

// TestCheckFormats checks the formats meant for scripts, and that they warn on
// stderr about a name that matched nothing.
func TestCheckFormats(t *testing.T) {
	_, out, _ := run(t, false, "check", "sudo", "1.9.15", "--format", "csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 2 || strings.Join(rows[1][:3], " ") != "CVE-2024-0003 affected 1.9.17p1" {
		t.Errorf("csv: %v, %q", err, rows)
	}
	if _, out, stderr := run(t, false, "check", "sudo", "1.9.15", "--format", "ids"); out != "CVE-2024-0003\n" || stderr != "" {
		t.Errorf("ids: %q, stderr %q", out, stderr)
	}
	if code, out, stderr := run(t, false, "check", "nothing-like-this", "--format", "ids"); code != 0 || out != "" || !strings.Contains(stderr, "not an all-clear") {
		t.Errorf("no match: exit code %d, %q, stderr %q", code, out, stderr)
	}
	// Without --distro this is compared as it is, and may be wrong.
	if _, _, stderr := run(t, false, "check", "sudo", "1.9.15-0ubuntu1"); !strings.Contains(stderr, "add --distro") {
		t.Errorf("distribution version: stderr %q", stderr)
	}
	_, out, _ = run(t, false, "check", "sudo", "1.8.20", "--format", "json")
	var doc struct {
		Results  []any // nil if missing or null
		Searched struct {
			Left int `json:"left_out_unaffected_per_source"`
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Results == nil || doc.Searched.Left != 1 {
		t.Errorf("json: %v, %s", err, out)
	}
}

// TestCheckArguments checks that mistakes are refused rather than answered with
// something else, and that an outage is not "no findings".
func TestCheckArguments(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{nil, "needs a name"},
		{[]string{"exchange", "server", "2019"}, "quote a name"},
		{[]string{"sudo", ""}, "version is empty"},
		{[]string{" "}, "name is empty"},
		{[]string{"pkg:pypi"}, "not a package URL"},
		{[]string{"sudo", "--distro", "arch"}, "must be one of"},
	} {
		if code, _, stderr := run(t, false, append([]string{"check"}, tt.args...)...); code != 2 || !strings.Contains(stderr, tt.want) {
			t.Errorf("%q: exit code %d, stderr %q", tt.args, code, stderr)
		}
	}
	if code, out, _ := run(t, true, "check", "sudo", "1.9.15"); code != exitUnavailable || out != "" {
		t.Errorf("outage: exit code %d, stdout %q", code, out)
	}
}
