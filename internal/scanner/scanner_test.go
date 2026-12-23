// Tests of the report readers, with a short made-up report for each format. The
// fields follow the scanners' documentation; no real scanner was run for them.

package scanner

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

// Reports with the difficulties of each format in them: IDs in another field
// than usual, findings without one, and descriptions that mention other IDs.
const (
	grypeReport = `{"matches":[
		{"vulnerability":{"id":"GHSA-jfh8-c2jp-5v3q","severity":"Critical","fix":{"versions":["2.15.0"],"state":"fixed"}},
		"relatedVulnerabilities":[{"id":"CVE-2021-44228"}],
		"artifact":{"name":"log4j-core","version":"2.14.1","locations":[{"path":"/app.jar"}]}},
		{"vulnerability":{"id":"ALAS-2024-1"},"relatedVulnerabilities":[],"artifact":{"name":"thing","version":"1"}}],
		"source":{"type":"image"},"descriptor":{"name":"grype"}}`
	trivyReport = `{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Target":"clean"},{"Target":"debian 12","Vulnerabilities":[
		{"VulnerabilityID":"CVE-2024-0003","PkgName":"sudo","InstalledVersion":"1.9-1","FixedVersion":"1.9.1, 1.10","Severity":"HIGH",
		"Description":"Not CVE-1999-0001."}]}]}`
	osvReport = `{"results":[{"source":{"path":"/src/package-lock.json"},"packages":[{"package":{"name":"lib","version":"1.0","ecosystem":"npm"},
		"vulnerabilities":[{"id":"GHSA-xgmw-vgg5-rr4v","aliases":["CVE-2024-0009"],"details":"See CVE-1999-0001"},{"id":"MAL-2024-1"}]}]}]}`
	snykProject = `{"ok":false,"packageManager":"npm","projectName":"app","vulnerabilities":[{"id":"SNYK-JS-1","severity":"high",
		"packageName":"w","version":"1.2.3","fixedIn":["1.4.0"],"upgradePath":[false,"w@1.4.0"],"identifiers":{"CVE":["CVE-2024-0001"],"CWE":["CWE-20"],"GHSA":[]},
		"description":"Unlike CVE-1999-0001"}]}`
	cycloneReport = `{"bomFormat":"CycloneDX","components":[{"name":"outer","components":[{"bom-ref":"a","name":"django","version":"4.2"}]}],
		"vulnerabilities":[{"id":"CVE-2024-0004","ratings":[{"severity":"high"}],"affects":[{"ref":"a"},{"ref":"gone"}]},
		{"id":"CVE-2024-0005","analysis":{"state":"not_affected"},"affects":[{"ref":"a"}]}]}`
)

// TestParse checks what is read from each format, written as "IDs package
// version fix target" for each finding.
func TestParse(t *testing.T) {
	for _, test := range []struct {
		name, data, format string
		want               []string
		withoutID, notes   int
	}{
		{"grype", grypeReport, "Grype", []string{"GHSA-jfh8-c2jp-5v3q,CVE-2021-44228 log4j-core 2.14.1 [2.15.0] /app.jar"}, 1, 0},
		{"trivy", trivyReport, "Trivy", []string{"CVE-2024-0003 sudo 1.9-1 [1.9.1 1.10] debian 12"}, 0, 0},
		{"trivy, clean", `{"SchemaVersion":2,"ArtifactName":"x"}`, "Trivy", nil, 0, 0},
		{"osv", osvReport, "OSV-Scanner", []string{"GHSA-xgmw-vgg5-rr4v,CVE-2024-0009 lib 1.0 [] /src/package-lock.json"}, 1, 0},
		{"osv, clean", `{"results":[]}`, "OSV-Scanner", nil, 0, 0},
		{"snyk", snykProject, "Snyk", []string{"CVE-2024-0001 w 1.2.3 [1.4.0] app"}, 0, 0},
		// The second project failed, and that must be said.
		{"snyk, several", "[" + snykProject + `,{"ok":false,"error":"no lock file","path":"b"}]`, "Snyk", []string{"CVE-2024-0001 w 1.2.3 [1.4.0] app"}, 0, 1},
		{"cyclonedx", cycloneReport, "CycloneDX", []string{"CVE-2024-0004 django 4.2 [] ", "CVE-2024-0004 gone  [] "}, 0, 1},
		{"text", "see cve-2024-1234, CVE-2024-1234 and ghsa-XGMW-vgg5-rr4v.", "text", []string{"CVE-2024-1234   [] ", "GHSA-xgmw-vgg5-rr4v   [] "}, 0, 0},
		{"other json", `{"results":[{"ruleId":"CVE-2024-1234"}]}`, "JSON of an unknown kind", []string{"CVE-2024-1234   [] "}, 0, 1},
	} {
		r, err := Parse([]byte(test.data))
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		var got []string
		for _, f := range r.Findings {
			got = append(got, fmt.Sprintf("%s %s %s %v %s", strings.Join(f.IDs, ","), f.Package, f.Version, f.FixedIn, f.Target))
		}
		if r.Format != test.format || strings.Join(got, "\n") != strings.Join(test.want, "\n") || r.WithoutID != test.withoutID || len(r.Notes) != test.notes {
			t.Errorf("%s: format %q, %d without ID, notes %q, findings %q", test.name, r.Format, r.WithoutID, r.Notes, got)
		}
	}
}

// TestParseRefuses checks that a file without an answer in it is an error, and
// never a clean report.
func TestParseRefuses(t *testing.T) {
	for _, data := range []string{"", "{}", "[]", "null", "command not found", `{"matches":"x","source":{}}`} {
		if r, err := Parse([]byte(data)); err == nil {
			t.Errorf("%q was read as %+v", data, r)
		}
	}
	for _, data := range []string{`{"bomFormat":"CycloneDX","components":[]}`, `{"spdxVersion":"SPDX-2.3"}`} {
		if _, err := Parse([]byte(data)); !errors.Is(err, ErrOnlyPackages) {
			t.Errorf("%s: %v", data, err)
		}
	}
}

// TestParseUTF16 checks a file as older versions of PowerShell write them.
func TestParseUTF16(t *testing.T) {
	data := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(trivyReport)) {
		data = append(data, byte(unit), byte(unit>>8))
	}
	if r, err := Parse(data); err != nil || len(r.Findings) != 1 {
		t.Errorf("%+v, %v", r, err)
	}
}
