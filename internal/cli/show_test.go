// Tests of the show and status commands against a fake cve.cat, which the
// tests of search use as well. testdata/record.json is a record made to be
// difficult: values this program does not know, control characters, a
// spreadsheet formula and a link to exploit code.

package cli

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
	"github.com/cve-cat/cvecat-cli/internal/inventory"
)

// run runs one command line against a fake cve.cat, with an empty cache of its
// own, and returns the exit code and what was printed. With down, the site
// fails every request.
func run(t *testing.T, down bool, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runOn(t, nil, "", down, args...)
}

// runOn is run on a made-up machine, with something on standard input.
func runOn(t *testing.T, host *inventory.Host, stdin string, down bool, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runWith(fakeSite(t, down), host, stdin, args...)
}

// runWith is runOn with a client for a site that is up already. host is nil for
// the real machine.
func runWith(client *fetch.Client, host *inventory.Host, stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = (&app{stdout: bufio.NewWriter(&out), stderr: &errOut, fetch: client, host: host, stdin: strings.NewReader(stdin)}).run(args)
	return code, out.String(), errOut.String()
}

// fakeSite starts a cve.cat with a few made-up records, which answers every
// request with an error if down is set. It returns a client for it that has an
// empty cache. The site stops at the end of the test.
func fakeSite(t *testing.T, down bool) *fetch.Client {
	t.Helper()
	record, err := os.ReadFile("testdata/record.json")
	if err != nil {
		t.Fatal(err)
	}
	products, err := os.ReadFile("../affected/testdata/affected.json")
	if err != nil {
		t.Fatal(err)
	}
	// All files the fake site has, by path. Anything else is "not found".
	files := map[string]string{
		"/v1/CVE-2099-0001.json": string(record),
		"/v1/affected.json":      string(products),
		"/v1/signals.json": `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","signals":[
			{"id":"CVE-2024-0003","risk":91,"label":"Active","epss":0.5,"kev_added":"2024-02-01","exploited_by":["kev"]},
			{"id":"CVE-2024-0004","risk":40}]}`,
		"/v1/index.json": `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","summaries":[
			{"id":"CVE-2099-0001","aliases":["GHSA-2222-3333-4444"],"headline":"Widget flaw","bucket":"high",
			"published":"2099-01-01","reviewed_at":"2099-01-02T00:00:00Z","products":["Acme Widget"]}]}`,
		"/v1/records.json": `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","since":"2098-10-07","records":[
			{"id":"CVE-2099-0002","title":"=Evil title\u001b[31m","risk":12,"published":"2099-01-03","products":[]}]}`,
		"/v1/changes.json": testChanges,
		"/v1/vendors.json": `{"schema_version":1,"generated_at":"2099-01-05T00:00:00Z","vendors":[
			{"slug":"palo-alto","name":"Palo Alto Networks","records":390,"exploited":18,"kev":15,"same_as":null},
			{"slug":"cyberark","name":"CyberArk, a Palo Alto Networks company","records":11,"exploited":0,"kev":0},
			{"slug":"old-palo","name":"PAN","records":390,"exploited":18,"kev":15,"same_as":"palo-alto"},
			{"slug":"red-hat","name":"Red Hat","records":3151,"exploited":9,"kev":8},
			{"slug":"redis","name":"Redis","records":52,"exploited":1,"kev":1},
			{"slug":"../../evil","name":"Evil","records":1,"exploited":99,"kev":0}]}`,
		"/v1/vendors/palo-alto.json": `{"schema_version":1,"feed":"https://cve.cat/x.xml","updated":"2099-01-04T00:00:00Z","entries":[
			{"kind":"change","at":"2099-01-04T00:00:00Z","id":"CVE-2024-0003","title":"[cve.cat change] CVE-2024-0003: EPSS 50%"},
			{"kind":"rollup","at":"2099-01-03T00:00:00Z","id":null,"title":"Many EPSS changes"},
			{"kind":"record","at":"2098-12-01T00:00:00Z","id":"CVE-2098-7777","title":"[cve.cat record] CVE-2098-7777: =Bad\u001b[31m"}]}`,
		"/v1/digest/index.json": `{"schema_version":1,"digests":[
			{"week":"2099-01-04","subject":"Newest","url":"https://cve.cat/digest/2099-01-04/"},
			{"week":"2098-12-28","subject":"Older","url":"https://cve.cat/digest/2098-12-28/"}]}`,
		"/v1/digest/2099-01-04.json": `{"schema_version":1,"week":"2099-01-04","subject":"Newest","sent_at":"2099-01-04T12:00:00Z",
			"entries":[{"id":"CVE-2024-0003","headline":"Lead","bucket":"critical","headliner":true,"kev":true,"cvss":9.8,"epss":0.5,
			"risk":{"score":91,"label":"Active","version":1},"tldr":"Patch.","url":"https://cve.cat/CVE-2024-0003/"},
			{"id":"CVE-2024-0004","headline":"Second","bucket":"low","headliner":false,"kev":false,"cvss":null,"epss":null,"tldr":null,"url":"u"}]}`,
		"/v1/digest/2098-12-28.json": `{"schema_version":1,"week":"2098-12-28","subject":"Older","sent_at":"2098-12-28T12:00:00Z","entries":[]}`,
		// Pulse has written its version as a string before. "evil" points
		// outside its folder.
		"/pulse/v1/index.json": `{"schema_version":"1","generated_at":"2099-01-05T00:00:00Z","metrics":[
			{"id":"exploited_30d","title":"New","json":"/pulse/v1/exploited_30d.json"},
			{"id":"vendor_risk","title":"Vendors","json":"/pulse/v1/vendor_risk.json"},
			{"id":"firehose","title":"Weeks","json":"/pulse/v1/firehose.json"},
			{"id":"evil","title":"Evil","json":"/pulse/v1/../../v1/index.json"}]}`,
		"/pulse/v1/exploited_30d.json": testExploited,
		"/pulse/v1/vendor_risk.json": `{"schema_version":1,"id":"vendor_risk","columns":[{"key":"vendor","label":"Vendor"},
			{"key":"index","label":"Index"}],"rows":[{"vendor":"Acme","index":-0.5},{"vendor":"Other","index":7.0}]}`,
		"/pulse/v1/firehose.json": testFirehose(),
		"/status.json": `{"generated_at":"2099-01-05T00:00:00Z","vulnerabilities":5,"summaries":2,
			"collectors":{"kev":{"last_ok":"2099-01-04T23:00:00Z","last_error":null},
			"osv":{"last_ok":null,"last_error":"timed out"}}}`,
	}
	return serve(t, files, down)
}

// serve starts a site with these files, by path. The rest is as for fakeSite.
func serve(t *testing.T, files map[string]string, down bool) *fetch.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		switch {
		case down:
			w.WriteHeader(http.StatusBadGateway)
		case !ok:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Write([]byte(body))
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv(fetch.DirEnv, t.TempDir())
	cache, err := fetch.OpenCache()
	if err != nil {
		t.Fatal(err)
	}
	client := fetch.New(server.URL, "test", cache, true)
	// Do not wait between retries, and use a fixed time, three hours after the
	// fake site was built.
	client.Sleep = func(time.Duration) {}
	client.Now = func() time.Time { return time.Date(2099, 1, 5, 3, 0, 0, 0, time.UTC) }
	return client
}

// TestShowText checks that text output has the facts that matter, keeps values
// it does not know, and leaves out what is unsafe to print.
func TestShowText(t *testing.T) {
	code, out, stderr := run(t, false, "show", "2099-0001")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	// Pieces of the output rather than all of it, so that rewording a line
	// does not break the test.
	for _, want := range []string{
		"/CVE-2099-0001/",
		"71 of 100, Some new label\n",
		"since 2099-01-02, per CISA KEV, VulnCheck KEV, some_new_source",
		"known use in ransomware",
		"  Second paragraph.",
		"- Acme Widget: >= 1.0, < 1.2",
		"https://acme.example/advisory",
		"(1 link to possible exploit code not listed)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q", want)
		}
	}
	if strings.Contains(out, "-poc") {
		t.Error("the output links a proof of concept")
	}
	if strings.ContainsAny(out, "\x1b\x07\u202e") {
		t.Error("control characters reached the terminal")
	}
	if t.Failed() {
		t.Log(out)
	}
}

// TestShowJSON checks that a record is passed on as cve.cat serves it, so that
// scripts can use fields this program has never heard of.
func TestShowJSON(t *testing.T) {
	_, out, _ := run(t, false, "show", "--format", "json", "CVE-2099-0001")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["a_field_added_later"] == nil {
		t.Error("JSON output dropped a field this program does not know")
	}
}

// TestShowCSV checks the values by column name, and that a title that looks
// like a formula is made harmless.
func TestShowCSV(t *testing.T) {
	_, out, _ := run(t, false, "show", "CVE-2099-0001", "--format=csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	for name, want := range map[string]string{
		"id": "CVE-2099-0001", "risk": "71", "epss": "0.1234", "ransomware": "true", "rating": "",
		"exploited_by": "cisa_kev;vulncheck_kev;some_new_source", "cwes": "CWE-1;CWE-2",
		"title": `'=HYPERLINK("https://evil.example/")`,
	} {
		if got := rows[1][slices.Index(rows[0], name)]; got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
}

// TestShowAlias checks that another name of a CVE leads to its record.
func TestShowAlias(t *testing.T) {
	code, out, _ := run(t, false, "show", "GHSA-2222-3333-4444")
	if code != 0 || !strings.HasPrefix(out, "CVE-2099-0001") {
		t.Errorf("exit code %d, output %q", code, out)
	}
}

// TestShowSomeMissing checks that one unknown ID is reported and sets the exit
// code, but does not keep the others from being shown.
func TestShowSomeMissing(t *testing.T) {
	code, out, stderr := run(t, false, "show", "CVE-2099-9999", "CVE-2099-0001", "--format", "csv")
	if code != exitNotFound || !strings.Contains(stderr, "CVE-2099-9999: not found") {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
	if strings.Count(out, "\n") != 2 { // the column names and one record
		t.Errorf("the ID that exists was not shown: %q", out)
	}
}

// TestOutageIsNotAnAnswer checks that nothing looks like a result when the
// site is down. "No answer" taken for "nothing found" is the worst mistake
// this program could make.
func TestOutageIsNotAnAnswer(t *testing.T) {
	code, out, stderr := run(t, true, "show", "CVE-2099-0001")
	if code != exitUnavailable || out != "" || !strings.Contains(stderr, "unavailable") {
		t.Errorf("exit code %d, stdout %q, stderr %q", code, out, stderr)
	}
	code, out, _ = run(t, true, "status", "--format", "json")
	var rep statusReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if code != exitUnavailable || rep.Site != nil || rep.Error == "" {
		t.Errorf("exit code %d, report %+v", code, rep)
	}
}

// TestStatus checks that the problems are pointed out: data that is late, and
// a source that never worked.
func TestStatus(t *testing.T) {
	code, out, _ := run(t, false, "status")
	for _, want := range []string{"3 hours ago (LATE", "never; last error: timed out", "status.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if code != 0 {
		t.Errorf("exit code %d", code)
	}
}
