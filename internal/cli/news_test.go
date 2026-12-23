// Tests of the changes, vendor, digest and triage commands. The fake site is in
// show_test.go; its changes are here.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/site"
)

// testChanges has every way a change can look: with and without a value before,
// and a kind this program does not know. The clock of the tests says 2099-01-05
// 03:00.
const testChanges = `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","since":"2098-12-06","tracking_since":"2098-12-10","changes":[
	{"id":"CVE-2024-0003","kind":"tier","from":"Confirmed","to":"Active","at":"2099-01-04T10:00:00Z","rating":"low"},
	{"id":"CVE-2024-0004","kind":"epss","from":0.0648,"to":0.5064,"at":"2099-01-03T10:00:00Z","rating":null},
	{"id":"CVE-2024-0003","kind":"kev","from":null,"to":"2099-01-02","at":"2099-01-02T10:00:00Z","rating":null},
	{"id":"CVE-2024-0002","kind":"new_kind","from":1,"to":2,"at":"2098-12-15T10:00:00Z","rating":null}]}`

// TestChangesFilters checks which changes come out, by ID and kind.
func TestChangesFilters(t *testing.T) {
	const tier, epss, kev, other = "0003 tier", "0004 epss", "0003 kev", "0002 new_kind"
	for args, want := range map[string]string{
		"":                                      tier + ", " + epss + ", " + kev, // the last week
		"--since 30h":                           tier,
		"--since 2099-01-03":                    tier + ", " + epss,
		"--since 2098-12-10":                    tier + ", " + epss + ", " + kev + ", " + other,
		"--kind kev,epss":                       epss + ", " + kev,
		"--kind new_kind --since 25d":           other, // only the site knows it
		"--exploited":                           tier + ", " + kev,
		"--kev":                                 tier + ", " + kev,
		"--vendor sudo":                         tier + ", " + kev,
		"--vendor nobody":                       "",
		"2024-0004":                             epss,
		"--since 2098-12-10 --vendor SUDO,acme": tier + ", " + kev + ", " + other,
	} {
		code, out, stderr := run(t, false, append([]string{"changes", "--format", "json"}, strings.Fields(args)...)...)
		var doc struct{ Results []struct{ ID, Kind string } }
		if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Results == nil {
			t.Fatalf("%s: %v, %s", args, err, out)
		}
		var got []string
		for _, r := range doc.Results {
			got = append(got, r.ID[len(r.ID)-4:]+" "+r.Kind)
		}
		if code != 0 || stderr != "" || strings.Join(got, ", ") != want {
			t.Errorf("%s: exit code %d, stderr %q, got %q, want %q", args, code, stderr, got, want)
		}
	}
	if _, _, stderr := run(t, false, "changes", "--since", "30d"); !strings.Contains(stderr, "from 2098-12-10 on") {
		t.Errorf("nothing says that the list does not reach back as far: %q", stderr)
	}
	for args, want := range map[string]string{
		"--kind nope": "the kinds are kev", "--vendor --": "no letters", "nope": "not a vulnerability ID",
		"--since soon": "7d or 24h", "--cursor x --limit 5": "never be listed",
	} {
		code, out, stderr := run(t, false, append([]string{"changes"}, strings.Fields(args)...)...)
		if code != exitUsage || out != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q", args, code, out, stderr)
		}
	}
}

// TestChangesText checks the wording of each kind, that changes of one
// vulnerability are together, and the exit code of --fail.
func TestChangesText(t *testing.T) {
	code, out, _ := run(t, false, "changes", "--since", "2098-12-10", "--fail")
	for _, want := range []string{
		"CVE-2024-0003        91 Active       50.0%  yes  -\n    Sudo project Sudo\n    2099-01-04 10:00  risk label from Confirmed to Active\n    2099-01-02 10:00  added to CISA KEV\n",
		"EPSS from 6.5% to 50.6%", "new_kind from 1 to 2", "4 changes.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if code != exitMatch {
		t.Errorf("exit code %d", code)
	}
	if code, _, _ := run(t, false, "changes", "--vendor", "nobody", "--fail"); code != 0 {
		t.Errorf("nothing listed: exit code %d", code)
	}
}

// TestCursor checks that each change is listed once over several runs, and
// that a failed run or a wrong file does not lose any.
func TestCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "job.json")
	// Runs the job and returns the IDs it lists.
	job := func(down bool, args ...string) (int, string) {
		code, out, _ := run(t, down, append([]string{"changes", "--format", "ids", "--cursor", path}, args...)...)
		return code, strings.Join(strings.Fields(out), " ")
	}
	if code, _ := job(true); code != exitUnavailable {
		t.Errorf("site down: exit code %d", code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a run without an answer made the file")
	}
	if code, out := job(false); code != 0 || out != "CVE-2024-0003 CVE-2024-0004" {
		t.Errorf("first run: exit code %d, %q", code, out)
	}
	if code, out := job(false, "--fail"); code != 0 || out != "" {
		t.Errorf("second run: exit code %d, %q", code, out)
	}
	if _, out, stderr := run(t, false, "changes", "--cursor", path); out != "" || stderr != "" {
		t.Errorf("nothing new must print nothing, or cron sends mail: %q, %q", out, stderr)
	}

	// Forget one change. It is older than others that were seen, and must be
	// listed all the same: cve.cat can publish them out of order.
	c, err := openCursor(path)
	if err != nil {
		t.Fatal(err)
	}
	late := site.Change{Kind: "epss", At: time.Date(2099, 1, 3, 10, 0, 0, 0, time.UTC)}
	late.ID = "CVE-2024-0004"
	if !c.has(&late) {
		t.Fatalf("the file does not have the change: %v", c.Seen)
	}
	delete(c.Seen, late.Key())
	if err := c.save(nil, time.Date(2099, 1, 5, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, out := job(false); out != "CVE-2024-0004" {
		t.Errorf("a late change: %q", out)
	}

	// Long after, what was seen last can have dropped out of the list.
	c.Updated = time.Date(2098, 11, 1, 0, 0, 0, 0, time.UTC)
	data, _ := json.Marshal(c)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, stderr := run(t, false, "changes", "--cursor", path); !strings.Contains(stderr, "not listed any more") {
		t.Errorf("nothing says that changes were missed: %q", stderr)
	}

	// Another file must not be overwritten, nor taken for a first run.
	if err := os.WriteFile(path, []byte(`{"my":"data"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := job(false); code != exitFailure || out != "" {
		t.Errorf("wrong file: exit code %d, %q", code, out)
	}
	if data, _ := os.ReadFile(path); string(data) != `{"my":"data"}` {
		t.Errorf("the file was changed: %s", data)
	}
	if code, _, _ := run(t, false, "changes", "--cursor", filepath.Join(path, "no", "such", "folder")); code != exitFailure {
		t.Errorf("no folder: exit code %d", code)
	}
}

// TestVendor checks how a name finds a vendor, and what is shown of it.
func TestVendor(t *testing.T) {
	// "palo alto" is the start of one name and only the middle of another. "PAN"
	// has been joined into the first.
	for _, name := range []string{"palo alto", "Palo-Alto Networks", "pan"} {
		code, out, stderr := run(t, false, "vendor", name)
		for _, want := range []string{"Palo Alto Networks: 390 records, 18 known exploited", "2099-01-04  change  CVE-2024-0003, risk Active, in CISA KEV\n            EPSS 50%",
			"rollup", "=Bad", "3 of the newest 3 entries"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the output lacks %q:\n%s", name, want, out)
			}
		}
		if code != 0 || stderr != "" || strings.Contains(out, "\x1b") {
			t.Errorf("%s: exit code %d, stderr %q, output %q", name, code, stderr, out)
		}
	}
	if code, out, _ := run(t, false, "vendor", "palo", "alto", "--format", "ids", "--since", "2099-01-01"); code != 0 || out != "CVE-2024-0003\n" {
		t.Errorf("ids: exit code %d, %q", code, out)
	}
	if _, out, _ := run(t, false, "vendor", "pan", "--format", "csv"); !strings.Contains(out, ",'=Bad") {
		t.Errorf("csv: a formula was not made harmless: %s", out)
	}
	if _, _, stderr := run(t, false, "vendor", "pan", "--since", "2090-01-01"); !strings.Contains(stderr, "newest 3 entries") {
		t.Errorf("nothing says that older entries are gone: %q", stderr)
	}
	if code, _, stderr := run(t, false, "vendor", "red"); code != exitUsage || !strings.Contains(stderr, "red-hat (3151 records), redis") {
		t.Errorf("several vendors: exit code %d, %q", code, stderr)
	}
	if code, _, _ := run(t, false, "vendor", "nobody"); code != exitNotFound {
		t.Errorf("no vendor: exit code %d", code)
	}
	if code, _, _ := run(t, false, "vendor", "evil"); code != exitUnavailable {
		t.Errorf("a path outside the vendors' folder: exit code %d", code)
	}
	if _, out, _ := run(t, false, "vendor", "--limit", "2"); !strings.Contains(out, "Evil\n       18    15      390  Palo Alto") || !strings.Contains(out, "2 of 5 vendors") {
		t.Errorf("list:\n%s", out)
	}
}

// TestDigest checks the latest issue, one by its day, and one that is not there.
func TestDigest(t *testing.T) {
	code, out, _ := run(t, false, "digest")
	for _, want := range []string{"Newest", "CVE-2024-0003        91 Active       50.0%  yes  critical\n    Lead", "Patch.", "As sent on 2099-01-04"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if code != 0 {
		t.Errorf("exit code %d", code)
	}
	if _, out, _ := run(t, false, "digest", "2098-12-28"); !strings.HasPrefix(out, "Older") {
		t.Errorf("by day: %q", out)
	}
	if code, out, _ := run(t, false, "digest", "2098-12-29"); code != exitNotFound || out != "" {
		t.Errorf("no such issue: exit code %d, %q", code, out)
	}
	if _, out, _ := run(t, false, "digest", "--list"); !strings.HasPrefix(out, "2099-01-04  Newest\n2098-12-28  Older") {
		t.Errorf("list: %q", out)
	}
	if _, out, _ := run(t, false, "digest", "--format", "csv"); !strings.Contains(out, "2099-01-04,CVE-2024-0004,low,,,,false,,,Second,u") {
		t.Errorf("csv: %s", out)
	}
}

// TestTriage checks what is listed of a report, what is only counted, and that
// aliases and repetitions do not make two findings of one.
func TestTriage(t *testing.T) {
	const report = `{"matches":[
		{"vulnerability":{"id":"CVE-2024-0003","severity":"Low","fix":{"versions":["2"]}},"artifact":{"name":"sudo","version":"1"}},
		{"vulnerability":{"id":"CVE-2024-0003","severity":"Low","fix":{"versions":["2"]}},"artifact":{"name":"sudo","version":"1"}},
		{"vulnerability":{"id":"CVE-2024-0004"},"artifact":{"name":"django","version":"5"}},
		{"vulnerability":{"id":"GHSA-2222-3333-4444"},"relatedVulnerabilities":[{"id":"CVE-2099-0001"}],"artifact":{"name":"widget","version":"1"}},
		{"vulnerability":{"id":"GHSA-9999-9999-9999"},"artifact":{"name":"other","version":"1"}},
		{"vulnerability":{"id":"CVE-2000-0001"},"artifact":{"name":"other","version":"1"}}],"descriptor":{}}`
	code, out, stderr := runOn(t, nil, report, false, "triage", "-", "--fail")
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"CVE-2024-0003 91 Active 50.0% yes - - sudo 1; fixed in 2 per Grype", "1 finding exploited now or in CISA KEV.",
		"Not shown: 2 with another signal", "2 without a signal", "Of these, 1 with only a GHSA ID", "standard input: Grype, 5 findings"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if code != exitMatch || stderr != "" {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
	for args, want := range map[string]string{
		"--all":         "CVE-2024-0003 CVE-2024-0004 CVE-2099-0001", // the alias under its own name, once
		"--exploited":   "CVE-2024-0003",
		"--rating high": "",
	} {
		_, out, _ := runOn(t, nil, report, false, append([]string{"triage", "-", "--format", "ids"}, strings.Fields(args)...)...)
		if got := strings.Join(strings.Fields(out), " "); got != want {
			t.Errorf("%s: got %q, want %q", args, got, want)
		}
	}
}

// TestTriageIncomplete checks that a file that cannot be read sets the exit code
// and is named, but does not hide what the others say.
func TestTriageIncomplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids.txt")
	if err := os.WriteFile(path, []byte("CVE-2024-0003"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(t, false, "triage", path, path+".gone")
	if code != exitFailure || !strings.Contains(out, "CVE-2024-0003") || !strings.Contains(out, "NOT READ") || !strings.Contains(stderr, "could not be read") {
		t.Errorf("exit code %d, stderr %q:\n%s", code, stderr, out)
	}
	if code, _, _ := run(t, false, "triage", path, path+".gone", "--fail"); code != exitMatch {
		t.Errorf("a match goes first: exit code %d", code)
	}
	code, _, stderr = runOn(t, nil, `{"spdxVersion":"SPDX-2.3"}`, false, "triage", "-")
	if code != exitFailure || !strings.Contains(stderr, "scan --sbom") {
		t.Errorf("an SBOM: exit code %d, stderr %q", code, stderr)
	}
	if code, out, _ := runOn(t, nil, "CVE-2024-0003", true, "triage", "-"); code != exitUnavailable || out != "" {
		t.Errorf("site down: exit code %d, %q", code, out)
	}
}

// TestScanSBOM checks that an SBOM goes through the same judgment as installed
// packages, and that nothing of this machine gets in.
func TestScanSBOM(t *testing.T) {
	const sbom = `{"bomFormat":"CycloneDX","components":[
		{"name":"sudo-ldap","version":"1.9.15-3","purl":"pkg:deb/debian/sudo-ldap@1.9.15-3?upstream=sudo"},
		{"name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}`
	code, out, _ := runOn(t, debianHost(t, "1.0-1"), sbom, false, "scan", "--sbom", "-", "--fail")
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"sudo 1.9.15-3 (dpkg), installed: sudo-ldap CVE-2024-0003 affected", "log4j-core 2.14.1 (maven) CVE-2021-44228 affected",
		"dpkg 1 package in standard input", "passed to cvecat triage"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if code != exitMatch {
		t.Errorf("exit code %d", code)
	}
	if code, _, stderr := runOn(t, nil, `{"matches":[]}`, false, "scan", "--sbom", "-"); code != exitFailure || !strings.Contains(stderr, "cvecat triage") {
		t.Errorf("a report: exit code %d, stderr %q", code, stderr)
	}
	if code, _, _ := runOn(t, nil, sbom, false, "scan", "npm", "--sbom", "-"); code != exitUsage {
		t.Errorf("with a manager: exit code %d", code)
	}
}
