// Tests of the scan command: what it lists, what it only counts, and the exit
// codes that scheduled jobs rely on. Reading package managers is tested in the
// inventory package. The fake site is in show_test.go.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cve-cat/cvecat-cli/internal/inventory"
)

// debianHost returns a machine with a sudo that is affected, unless its
// changelog says otherwise, a kernel that is not, and no programs to run. sudo
// is that package's version.
func debianHost(t *testing.T, sudo string) *inventory.Host {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "var", "lib", "dpkg")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	status := "Package: sudo-ldap\nSource: sudo\nVersion: " + sudo + "\n\n" +
		"Package: linux-image-6.13.0-1-amd64\nSource: linux-signed-amd64 (6.13.0+1)\nVersion: 6.13.0-1\n"
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
	return &inventory.Host{Root: root, Getenv: func(string) string { return "" },
		Run: func(string, ...string) ([]byte, error) { return nil, exec.ErrNotFound }}
}

// TestScanText checks what a person has to be told: the package as installed,
// what was read, and how far the answer can be trusted.
func TestScanText(t *testing.T) {
	dir := t.TempDir() // an empty project
	code, out, stderr := runOn(t, debianHost(t, "1.9.15-3+deb13u1"), "", false, "scan", "--dir", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	flat := strings.ReplaceAll(out, "\n", " ")
	for _, want := range []string{"sudo 1.9.15-3+deb13u1 (dpkg), installed: sudo-ldap", "CVE-2024-0003        affected       91 Active",
		"1 vulnerability listed.", "1 whose source states the version is not affected", "2 packages in",
		"may be fixed already", "No changelog could be read for sudo.", "Checked against 7"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	// This version cannot be compared with the fixed one, 1.9.17p1.
	_, out, _ = runOn(t, debianHost(t, "1.9.17-1"), "", false, "scan", "dpkg")
	flat = strings.ReplaceAll(out, "\n", " ")
	if strings.Contains(flat, "CVE-") || strings.Contains(flat, "No changelog") ||
		!strings.Contains(flat, "1 more to check by hand") || !strings.Contains(flat, "1 of them exploited") {
		t.Errorf("unknown must be counted, not listed:\n%s", out)
	}
	if _, out, _ = runOn(t, debianHost(t, "1.9.17-1"), "", false, "scan", "dpkg", "--unknown"); !strings.Contains(out, "CVE-2024-0003        check by hand") {
		t.Errorf("--unknown does not list it:\n%s", out)
	}
}

// TestScanChangelog checks that a fix the distribution names is not reported,
// but counted, and that --all still shows it.
func TestScanChangelog(t *testing.T) {
	host := func() *inventory.Host {
		h := debianHost(t, "1.0-1")
		db := filepath.Join(h.Root, "var", "lib", "rpm")
		if err := os.MkdirAll(db, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(db, "rpmdb.sqlite"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		h.Run = func(_ string, args ...string) ([]byte, error) {
			if args[0] == "-qa" {
				return []byte("sudo\t0:1.9.15-2.el9\tsudo-1.9.15-2.el9.src.rpm\n"), nil
			}
			return []byte("- Fix CVE-2024-0003\n"), nil
		}
		return h
	}
	if code, out, _ := runOn(t, host(), "", false, "scan", "rpm", "--fail"); code != 0 || strings.Contains(out, "CVE-") || !strings.Contains(out, "1 named in the package's changelog") {
		t.Errorf("exit code %d:\n%s", code, out)
	}
	if code, out, _ := runOn(t, host(), "", false, "scan", "rpm", "--fail", "--all"); code != 0 || !strings.Contains(out, "in changelog") {
		t.Errorf("--all: exit code %d:\n%s", code, out)
	}
}

// TestScanFormats checks the formats meant for scripts, and lists from other
// machines.
func TestScanFormats(t *testing.T) {
	const list = "Django==4.2.1\nflask>=1\n"
	code, out, stderr := runOn(t, nil, list, false, "scan", "pip", "--stdin", "--format", "csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if code != 0 || err != nil || len(rows) != 2 || strings.Join(rows[1][:5], " ") != "Django 4.2.1 4.2.1 pip false" || rows[1][9] != "4.2.17" {
		t.Errorf("csv: exit code %d, %v, %q", code, err, rows)
	}
	if !strings.Contains(stderr, "no exact version") {
		t.Errorf("nothing says that flask was not checked: %q", stderr)
	}
	if _, out, _ := runOn(t, nil, list, false, "scan", "pip", "--stdin", "--format", "ids"); out != "CVE-2024-0004\n" {
		t.Errorf("ids: %q", out)
	}
	_, out, _ = runOn(t, nil, "Django==4.2.17\n", false, "scan", "pip", "--stdin", "--format", "json")
	var doc struct {
		Results []any // nil if missing or null
		Left    struct {
			Unaffected int `json:"unaffected_per_source"`
		} `json:"left_out"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Results == nil || doc.Left.Unaffected != 1 {
		t.Errorf("json: %v, %s", err, out)
	}
}

// TestScanScopedName checks that a scoped npm package is not taken for software
// that has only the last part of its name.
func TestScanScopedName(t *testing.T) {
	lock := `{"packages":{"node_modules/@babel/sudo":{"version":"1.9.15"}}}`
	if _, out, _ := runOn(t, nil, lock, false, "scan", "npm", "--stdin", "--all", "--format", "ids"); out != "" {
		t.Errorf("found %q", out)
	}
}

// TestScanExitCodes checks that a job can tell a match, a scan that is not
// complete, a mistake and an outage apart.
func TestScanExitCodes(t *testing.T) {
	affected := func() *inventory.Host { return debianHost(t, "1.9.15-1") }
	for _, tt := range []struct {
		name  string
		host  *inventory.Host
		stdin string
		down  bool
		args  []string
		want  int
	}{
		{"match", affected(), "", false, []string{"dpkg"}, 0},
		{"match with --fail", affected(), "", false, []string{"dpkg", "--fail"}, exitMatch},
		{"filtered with --fail", affected(), "", false, []string{"dpkg", "--fail", "--label", "Widespread"}, 0},
		{"one is missing", affected(), "", false, []string{"dpkg", "pacman"}, exitFailure},
		{"a match is certain all the same", affected(), "", false, []string{"dpkg", "pacman", "--fail"}, exitMatch},
		{"nothing to read", affected(), "", false, []string{"pacman"}, exitFailure},
		{"outage", affected(), "", true, []string{"dpkg", "--fail"}, exitUnavailable},
		{"wrong list", nil, "command not found", false, []string{"dpkg", "--stdin"}, exitFailure},
		{"unknown manager", affected(), "", false, []string{"brew"}, exitUsage},
		{"--stdin without a manager", nil, "", false, []string{"--stdin"}, exitUsage},
		{"no such folder", affected(), "", false, []string{"--dir", "no/such/folder"}, exitUsage},
	} {
		if code, _, stderr := runOn(t, tt.host, tt.stdin, tt.down, append([]string{"scan"}, tt.args...)...); code != tt.want {
			t.Errorf("%s: exit code %d, want %d; stderr %q", tt.name, code, tt.want, stderr)
		}
	}
	if code, _, _ := run(t, false, "check", "sudo", "1.9.15", "--fail"); code != exitMatch {
		t.Errorf("check --fail: exit code %d", code)
	}
	if code, _, _ := run(t, false, "check", "sudo", "1.8.20", "--fail", "--all"); code != 0 {
		t.Errorf("check --fail with an unaffected version: exit code %d", code)
	}
}
