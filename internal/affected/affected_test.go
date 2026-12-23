// Tests of finding products and judging versions. testdata/affected.json is a
// small index in cve.cat's format, shared with its MCP server's tests. Most of
// it is made up; the kernel record (CVE-2024-0001) is from the real file.

package affected

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// load returns the records of the test index.
func load(t *testing.T) []Record {
	t.Helper()
	data, err := os.ReadFile("testdata/affected.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Records []Record }
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	return file.Records
}

// TestJudge judges versions against all entries of a record, combined. The
// kernel's record has two, which only give the right answer together.
func TestJudge(t *testing.T) {
	const kernel, widget, sudo = "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"
	tests := []struct {
		id, version string
		status      Status
		fixed       string
	}{
		{kernel, "4.9.88", NotAffected, ""},
		{kernel, "4.19.90", IsAffected, "4.20"},
		{kernel, "5.10.230", IsAffected, "5.10.231"},
		{kernel, "5.10.231", NotAffected, ""},
		{kernel, "6.12.1", IsAffected, "6.12.2"},
		{kernel, "6.13", NotAffected, ""},
		{kernel, "5.4", IsAffected, "5.4.287"},
		{kernel, "5.5", IsAffected, ""}, // a branch that is no longer maintained
		{sudo, "1.8.20p2", NotAffected, ""},
		{sudo, "1.9.15", IsAffected, "1.9.17p1"},
		{sudo, "1.9.17", Unknown, ""},
		{widget, "12.0(3)T1", IsAffected, ""},
		{widget, "9.17", Unknown, ""}, // because of the second entry, which is raw text
		{"CVE-2024-0005", "1.0", NotStated, ""},
		{"CVE-2021-44228", "", NoVersionGiven, ""},
	}
	records := load(t)
	for _, tt := range tests {
		i := slices.IndexFunc(records, func(r Record) bool { return r.ID == tt.id })
		var verdicts []Verdict
		for n := range records[i].Affected {
			verdicts = append(verdicts, records[i].Affected[n].Judge(tt.version))
		}
		got := Combine(verdicts)
		if got.Status != tt.status || got.FixedIn != tt.fixed {
			t.Errorf("%s %q: %+v, want %s, fixed in %q", tt.id, tt.version, got, tt.status, tt.fixed)
		}
		if tt.version == "5.5" && !strings.HasSuffix(got.Note, "stated unaffected is 5.10.231") {
			t.Errorf("5.5: the note does not name the next version: %q", got.Note)
		}
	}
	// Alone, the first entry lists other versions and says nothing on the rest.
	i := slices.IndexFunc(records, func(r Record) bool { return r.ID == widget })
	if got := records[i].Affected[0].Judge("9.17"); got.Status != NotListed {
		t.Errorf("an unlisted version without a default status: %+v", got)
	}
}

// TestJudgeDoubt checks that a version is not called affected when a statement
// that could not be compared might say the opposite.
func TestJudgeDoubt(t *testing.T) {
	e := Entry{
		Ranges:     []Range{{Scheme: "generic", Introduced: "1.0", Fixed: "3.0"}},
		Unaffected: []Unaffected{{Scheme: "generic", Version: "2.0p1"}},
	}
	if got := e.Judge("2.0p2"); got.Status != Unknown {
		t.Errorf("2.0p2: %+v", got)
	}
	if got := e.Judge("1.5"); got.Status != IsAffected || got.FixedIn != "3.0" {
		t.Errorf("1.5: %+v", got)
	}
}

// TestFind looks products up in all the ways there are, and checks which
// records come back and how each says it was found.
func TestFind(t *testing.T) {
	purl := func(s string) *PURL {
		p, ok := ParsePURL(s)
		if !ok {
			t.Fatalf("%q was not read", s)
		}
		return &p
	}
	tests := []struct {
		name    string
		product Product
		ids     string
		via     string // how the first one was found; a prefix
	}{
		{"case is ignored", Product{Name: "SUDO"}, "CVE-2024-0003", "name"},
		{"kernel package", Product{Name: "kernel-core"}, "CVE-2024-0001", "name alias"},
		{"kernel image", Product{Name: "linux-image-4.9.0-8-amd64"}, "CVE-2024-0001", "name alias"},
		{"purl", Product{PURL: purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")}, "CVE-2021-44228", "purl"},
		{"artifact alone", Product{Name: "log4j-core"}, "CVE-2021-44228", "name"},
		{"scoped npm package", Product{Name: "@babel/sudo"}, "", ""},
		{"scoped npm purl", Product{PURL: purl("pkg:npm/%40babel/sudo@1.9.15")}, "", ""},
		{"part of a name", Product{Name: "widget"}, "", ""},
		{"other ecosystem", Product{Name: "django", Ecosystem: "npm"}, "", ""},
		{"right vendor", Product{Name: "widget server", Vendor: "acme"}, "CVE-2024-0002 CVE-2024-0005", "name"},
		{"wrong vendor", Product{Name: "widget server", Vendor: "other"}, "", ""},
		{"wrong vendor for a kernel package", Product{Name: "kernel-core", Vendor: "other"}, "", ""},
		{"placeholder", Product{Name: "n/a"}, "", ""},
		{"subpackage", Product{Name: "sudo-devel"}, "", ""},
		{"subpackage, stripped", Product{Name: "sudo-devel", StripSuffixes: true}, "CVE-2024-0003", "name after suffix strip (sudo-devel to sudo)"},
	}
	index := NewIndex(load(t))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found := index.Find(tt.product)
			var ids []string
			for _, m := range found {
				ids = append(ids, m.Record.ID)
			}
			if got := strings.Join(ids, " "); got != tt.ids {
				t.Fatalf("found %q, want %q", got, tt.ids)
			}
			if len(found) > 0 && !strings.HasPrefix(found[0].Via, tt.via) {
				t.Errorf("found by %q, want %q", found[0].Via, tt.via)
			}
		})
	}
	// What "widget" did not match must be suggested.
	if got := index.Similar(Product{Name: "widget"}, nil, 10); !slices.Equal(got, []string{"Widget Server (Acme Corp)", "Widget Agent (Acme Corp)"}) {
		t.Errorf("similar names: %q", got)
	}
	// With a match, longer names are still suggested, but not the match itself.
	records := []Record{{ID: "A", Affected: []Entry{{Product: "Mail Server"}, {Product: "Mail Server 2019"}, {Product: "Mail"}}}}
	index, product := NewIndex(records), Product{Name: "mail server"}
	if got := index.Similar(product, index.Find(product), 10); !slices.Equal(got, []string{"Mail Server 2019"}) {
		t.Errorf("similar names besides a match: %q", got)
	}
}

// TestParsePURL checks encoded scopes, parts to ignore, and Python's name rules.
func TestParsePURL(t *testing.T) {
	want := PURL{Type: "npm", Namespace: "@scope", Name: "name", Version: "1.0.0"}
	// Both ways of writing a scope are common.
	for _, s := range []string{"pkg:npm/%40scope/name@1.0.0?arch=x#sub", "pkg:npm/@scope/name@1.0.0"} {
		if got, ok := ParsePURL(s); !ok || got != want {
			t.Errorf("%s: %+v, %v", s, got, ok)
		}
	}
	if p, _ := ParsePURL("pkg:deb/debian/libssl3@3.0.2-1?arch=amd64&upstream=openssl%403.0.2-1"); p.Upstream != "openssl@3.0.2-1" {
		t.Errorf("upstream %q", p.Upstream)
	}
	if p, _ := ParsePURL("pkg:pypi/Zope_Interface"); p.key() != "pypi//zope-interface" {
		t.Errorf("key %q", p.key())
	}
	for _, s := range []string{"", "not a purl", "pkg:npm", "pkg:npm/%zz"} {
		if _, ok := ParsePURL(s); ok {
			t.Errorf("%q was read as a package URL", s)
		}
	}
}

// TestStripSuffix checks which names lose an ending, and that a real name is
// never cut down to nothing or to a placeholder.
func TestStripSuffix(t *testing.T) {
	for name, want := range map[string]string{
		"openssh-server": "openssh", "openssl-libs": "openssl", "libssl-dev": "libssl",
		"openssh-server-common": "openssh", "openssh": "", "x-server": "", "n/a-common": "", "": "",
	} {
		if got := StripSuffix(name); got != want {
			t.Errorf("StripSuffix(%q) = %q, want %q", name, got, want)
		}
	}
}

// TestDistroNames checks that a distribution's package is not taken for one of
// the same name in npm or PyPI, while a plain name still finds both.
func TestDistroNames(t *testing.T) {
	x := NewIndex([]Record{
		{ID: "npm", Affected: []Entry{{Product: "tar", Package: "tar", Ecosystem: "npm", PURL: "pkg:npm/tar"}}},
		{ID: "gnu", Affected: []Entry{{Vendor: "GNU", Product: "tar"}}},
		{ID: "url", Affected: []Entry{{Product: "tar", Ecosystem: "https://ftp.gnu.org/gnu/tar"}}},
		{ID: "drupal", Affected: []Entry{{Product: "drupal/tar", Ecosystem: "Packagist:https://packages.drupal.org/8"}}},
	})
	deb, _ := ParsePURL("pkg:deb/debian/tar@1.35")
	npm, _ := ParsePURL("pkg:npm/tar@7.0.0")
	for _, tt := range []struct {
		product Product
		want    string
	}{
		{Product{Name: "tar", Distro: true}, "gnu url"},
		{Product{PURL: &deb}, "gnu url"},
		{Product{PURL: &npm}, "gnu npm url"}, // an entry without an ecosystem can be any
		{Product{Name: "tar"}, "drupal gnu npm url"},
	} {
		var got []string
		for _, m := range x.Find(tt.product) {
			got = append(got, m.Record.ID)
		}
		if s := strings.Join(got, " "); s != tt.want {
			t.Errorf("%+v: got %q, want %q", tt.product, s, tt.want)
		}
	}
	if name := (&Entry{Product: "tar", Ecosystem: "npm"}).Name(); name != "tar (npm)" {
		t.Errorf("got the name %q", name)
	}
}
