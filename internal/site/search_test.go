// Tests of searching: what matches, in which order, which files are downloaded
// for it, and what the user is told was left out. The entries are made up so
// that each filter and order picks something different.

package site

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// testIndex has two summaries: one with every value, and an older one with as
// few as possible.
const testIndex = `{"schema_version":1,"generated_at":"2026-12-20T12:00:00Z","summaries":[
{"id":"CVE-2026-2000","bucket":"high","headline":"Widget flaw","tldr":"Patch soon.","kev":true,"kev_added":"2026-12-02",
 "risk":80,"risk_label":"Active","cvss":7.5,"epss":0.5,"published":"2026-12-01","reviewed_at":"2026-12-03T23:59:00Z",
 "aliases":["GHSA-2222-3333-4444"],"products":["Acme Corp Widget"]},
{"id":"CVE-2020-1000","bucket":"low","headline":"An old flaw","tldr":"","kev":false,"kev_added":null,
 "risk":null,"risk_label":null,"cvss":null,"epss":null,"published":"2020-05-01","reviewed_at":"2026-12-04T00:00:00Z",
 "aliases":[],"products":["n/a Acme(R) Tool"]}]}`

// testRecords has the kinds of recent records: a normal one, one without a CVE
// ID or scores, and an old one that is there because it was added to CISA KEV
// lately. The last also has a label this program does not know.
const testRecords = `{"schema_version":1,"generated_at":"2026-12-20T12:00:00Z","since":"2026-09-21","records":[
{"id":"CVE-2026-3000","title":"Gadget overflow","cvss":9.8,"epss":0.1,"kev":false,"risk":5,"published":"2026-12-05",
 "products":["Other Acme Gadget"]},
{"id":"MAL-2026-1","title":"Bad package","cvss":null,"epss":null,"kev":false,"risk":null,"published":"2026-12-05","products":["badpkg"]},
{"id":"CVE-2019-4000","title":"Late KEV entry","cvss":4,"epss":0.9,"kev":true,"kev_added":"2026-12-10","risk":90,
 "risk_label":"Some new label","published":"2019-01-01","products":["Zeta Server"]}]}`

// test2021 is a year file. Its second record was only published in the year
// after.
const test2021 = `{"schema_version":1,"generated_at":"2026-12-01T12:00:00Z","year":"2021","records":[
{"id":"CVE-2021-5000","title":"Logger lookup","cvss":10,"epss":1,"kev":true,"kev_added":"2021-12-10","risk":100,
 "risk_label":"Widespread","published":"2021-12-10","products":["Logger"]},
{"id":"CVE-2021-5001","title":"Logger again","cvss":3,"epss":0.1,"kev":false,"risk":1,"published":"2022-02-01","products":[]}]}`

// test2020 is older than the index: it still lists a record that has a summary
// by now.
const test2020 = `{"schema_version":1,"generated_at":"2026-12-01T12:00:00Z","year":"2020","records":[
{"id":"CVE-2020-1000","title":"An old flaw","cvss":null,"published":"2020-05-01","products":[]}]}`

// testEmpty is a year file that exists but has nothing to find.
const testEmpty = `{"schema_version":1,"generated_at":"2026-12-01T12:00:00Z","records":[]}`

// searchSite returns a Site that reads from a fake cve.cat with an empty
// cache, and a function that returns the files asked for so far. Any warning
// fails the test.
func searchSite(t *testing.T) (s *Site, asked func() []string) {
	files := map[string]string{"/v1/index.json": testIndex, "/v1/records.json": testRecords,
		"/v1/records/2021.json": test2021, "/v1/records/2020.json": test2020,
		"/v1/records/2022.json": testEmpty, "/v1/records/other.json": testEmpty}
	var mu sync.Mutex // the server runs in goroutines of its own
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, strings.TrimPrefix(r.URL.Path, "/v1/"))
		mu.Unlock()
		if body, ok := files[r.URL.Path]; ok {
			w.Write([]byte(body))
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv(fetch.DirEnv, t.TempDir())
	cache, err := fetch.OpenCache()
	if err != nil {
		t.Fatal(err)
	}
	c := fetch.New(server.URL, "test", cache, false)
	c.Now = func() time.Time { return time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC) }
	c.Sleep = func(time.Duration) {}
	return &Site{Fetch: c, Warn: func(m string) { t.Errorf("warning: %s", m) }},
		func() []string { mu.Lock(); defer mu.Unlock(); return paths }
}

// ids returns the IDs of entries in one string, without "CVE-", so that the
// tests can state results briefly.
func ids(entries []*Entry) string {
	var out []string
	for _, e := range entries {
		out = append(out, strings.TrimPrefix(e.ID, "CVE-"))
	}
	return strings.Join(out, " ")
}

// TestSearch checks every filter and order by the IDs that come out, in order.
func TestSearch(t *testing.T) {
	s, _ := searchSite(t)
	for _, tt := range []struct {
		name string
		q    Query
		want string
	}{
		{"everything, newest first", Query{}, "2026-3000 MAL-2026-1 2026-2000 2020-1000 2019-4000"},
		{"summaries by approval", Query{In: InSummaries}, "2020-1000 2026-2000"},
		{"records", Query{In: InRecords}, "2026-3000 MAL-2026-1 2019-4000"},
		{"all words, any field, any case", Query{Words: " PATCH  widget "}, "2026-2000"},
		{"alias", Query{Words: "ghsa-2222"}, "2026-2000"},
		{"vendor starts the name", Query{Vendor: "acme"}, "2026-2000 2020-1000"},
		{"vendor of two words", Query{Vendor: "Acme Corp."}, "2026-2000"},
		{"vendor is whole words", Query{Vendor: "acm"}, ""},
		{"rating", Query{MinRating: "medium"}, "2026-2000"},
		{"severity", Query{MinSeverity: "medium"}, "2026-3000 2026-2000 2019-4000"},
		{"label, and an unknown one", Query{MinLabel: "Reported"}, "2026-2000"},
		{"KEV", Query{KEV: true, Sort: SortKEV}, "2019-4000 2026-2000"},
		{"published days are inclusive", Query{PublishedFrom: "2026-12-01", PublishedTo: "2026-12-01"}, "2026-2000"},
		{"reviewed days are inclusive", Query{ReviewedFrom: "2026-12-03", ReviewedTo: "2026-12-03"}, "2026-2000"},
		{"no value sorts last", Query{Sort: SortRisk}, "2019-4000 2026-2000 2026-3000 MAL-2026-1 2020-1000"},
		{"and last when reversed", Query{Sort: SortRisk, Reverse: true}, "2026-3000 2026-2000 2019-4000 MAL-2026-1 2020-1000"},
		{"by title", Query{Sort: SortTitle}, "2020-1000 MAL-2026-1 2026-3000 2019-4000 2026-2000"},
		{"by ID", Query{Sort: SortID}, "2026-3000 2026-2000 2020-1000 2019-4000 MAL-2026-1"},
		{"one ID year", Query{FirstYear: 2021, LastYear: 2021}, "2021-5001 2021-5000"},
		{"ID years, no duplicates", Query{FirstYear: 2020, LastYear: 2021}, "2021-5001 2021-5000 2020-1000"},
		{"an old ID", Query{Words: "cve 2021 5000"}, "2021-5000"},
		{"old dates find earlier IDs", Query{PublishedFrom: "2022-01-01", PublishedTo: "2022-12-31"}, "2021-5001"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := s.Search(tt.q)
			if err != nil || ids(got) != tt.want {
				t.Errorf("got %q, %v; want %q", ids(got), err, tt.want)
			}
		})
	}
}

// TestSearchScope checks that a search downloads no more than it needs, and
// admits when records that could match were not searched.
func TestSearchScope(t *testing.T) {
	for _, tt := range []struct {
		name    string
		q       Query
		want    string // files asked for
		missing string // part of the note, "" for none
	}{
		{"default", Query{}, "index.json records.json", "before 2026-09-21"},
		{"recent dates", Query{PublishedFrom: "2026-12-01"}, "index.json records.json", ""},
		{"only summaries can match", Query{MinRating: "low"}, "index.json", ""},
		{"a year", Query{FirstYear: 2021, LastYear: 2021}, "index.json records/2021.json", ""},
		{"old dates", Query{In: InRecords, PublishedFrom: "2022-01-01", PublishedTo: "2022-12-31"},
			"records.json records/2021.json records/2022.json records/other.json", "before 2021"},
		{"this year's file does not exist yet", Query{FirstYear: 2026, LastYear: 2026}, "index.json records/2026.json", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, asked := searchSite(t) // a new one each time, or the cache would hide requests
			_, scope, err := s.Search(tt.q)
			if err != nil {
				t.Fatal(err)
			}
			if got := asked(); !slices.Equal(got, strings.Fields(tt.want)) {
				t.Errorf("asked for %v, want %s", got, tt.want)
			}
			if !strings.Contains(scope.Missing, tt.missing) || (scope.Missing != "") != (tt.missing != "") {
				t.Errorf("not searched: %q, want %q", scope.Missing, tt.missing)
			}
		})
	}
}

// TestSearchFileGone checks that a year file that should exist but does not is
// an error. Without it, a search would find nothing and look complete.
func TestSearchFileGone(t *testing.T) {
	s, _ := searchSite(t)
	_, _, err := s.Search(Query{FirstYear: 2019, LastYear: 2019})
	var un *fetch.Unavailable
	if !errors.As(err, &un) {
		t.Errorf("a missing file must not pass for an empty one; got %v", err)
	}
}
