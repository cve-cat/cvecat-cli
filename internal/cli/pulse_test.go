// Tests of the pulse command: joining, filtering, sorting and the output
// formats. The fake site is in show_test.go; its larger metrics are here.

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testExploited is a list of vulnerabilities with every kind of column, values
// that are missing, a column the metric does not list ("source"), and text that
// is unsafe in a terminal or spreadsheet. The clock of the tests says
// 2099-01-05.
const testExploited = `{"schema_version":1,"id":"exploited_30d","title":"New","summary":"Four.","method":"Counted.",
	"generated_at":"2099-01-05T00:00:00Z","columns":[{"key":"cve","label":"CVE"},{"key":"url","label":"Page"},
	{"key":"vendor","label":"Vendor"},{"key":"risk_score","label":"Risk (%)"},{"key":"label","label":"Risk label"},
	{"key":"first_reported","label":"First reported"},{"key":"cisa_kev","label":"CISA KEV"},{"key":"ransomware","label":"R"}],
	"rows":[
	{"cve":"CVE-2024-0003","url":"/CVE-2024-0003/","vendor":"Acme","risk_score":9.0,"label":"Active","first_reported":"2099-01-04","cisa_kev":"2099-01-04","ransomware":true},
	{"cve":"CVE-2024-0004","url":"/CVE-2024-0004/","vendor":"=Evil\u001b[31m","risk_score":100.0,"label":"Reported","first_reported":"2098-12-20","cisa_kev":null,"ransomware":false},
	{"cve":"CVE-2099-0001","url":"/CVE-2099-0001/","vendor":"Acme","risk_score":50.5,"label":"Widespread","first_reported":"2098-12-08","cisa_kev":null,"ransomware":false,"source":"x"},
	{"cve":"CVE-2099-0009","url":"/CVE-2099-0009/","vendor":null,"risk_score":null,"label":null,"first_reported":"2099-01-05","cisa_kev":null,"ransomware":false}]}`

// testFirehose returns a metric by week with one row more than text output
// shows by default. The last starts on 2098-12-29.
func testFirehose() string {
	var rows []string
	for i := range textLimit + 1 {
		week := time.Date(2098, 12, 29, 0, 0, 0, 0, time.UTC).AddDate(0, 0, 7*(i-textLimit))
		rows = append(rows, fmt.Sprintf(`{"week":%q,"published":%d}`, week.Format(time.DateOnly), i))
	}
	return `{"schema_version":1,"id":"firehose","columns":[{"key":"week","label":"Week of"},{"key":"published","label":"P"}],
		"rows":[` + strings.Join(rows, ",") + "]}"
}

// TestPulseRows checks which rows come out, and in which order, by their IDs.
func TestPulseRows(t *testing.T) {
	const a, b, c, d = "0003", "0004", "0001", "0009" // the rows in the file's order, by the end of the ID
	for _, test := range []struct {
		args string // separated by "|", as conditions can have spaces
		want []string
	}{
		{"", []string{a, b, c, d}},
		{"--where|risk_score>=50", []string{b, c}},     // as numbers: as text, 9 is more than 100
		{"--where|risk_score < 50", []string{a}},       // no value is not below 50
		{"--where|label>=active", []string{a, c}},      // by urgency, in any case
		{"--where|label!=Active", []string{b, c, d}},   // no value is not Active either
		{"--where|cisa_kev=", []string{b, c, d}},       // has no value
		{"--where|cisa_kev!=", []string{a}},            // has one
		{"--where|vendor~ACM", []string{a, c}},         // contains
		{"--where|vendor!~acm", []string{b, d}},        // does not
		{"--where|ransomware=true", []string{a}},       //
		{"--where|first_reported>=2d", []string{a, d}}, // days ago, in a column of dates
		{"--where|vendor=acme|--where|risk_score>10", []string{c}},
		{"--from|2098-12-20|--to|2099-01-04", []string{a, b}}, // both days included
		{"--from|7d|--date|cisa_kev", []string{a}},
		{"--sort|risk_score", []string{b, c, a, d}},           // no value goes last,
		{"--sort|risk_score|--reverse", []string{a, c, b, d}}, // both ways
		{"--sort|label", []string{c, a, b, d}},                // by urgency
		{"--sort|first_reported|--limit|2", []string{d, a}},
		{"--join|signals|--where|signals.kev_added!=", []string{a}},
		{"--join|changes|--where|changes.count=2", []string{a}},
		{"--join|vendor_risk|--where|vendor_risk.index<0", []string{a, c}},
	} {
		args := []string{"pulse", "exploited-30D", "--format", "ids"} // the ID in a form people may type
		if test.args != "" {
			args = append(args, strings.Split(test.args, "|")...)
		}
		code, out, stderr := run(t, false, args...)
		var got []string
		for _, id := range strings.Fields(out) {
			got = append(got, id[len(id)-4:])
		}
		if code != 0 || stderr != "" || strings.Join(got, " ") != strings.Join(test.want, " ") {
			t.Errorf("%s: exit code %d, got %v, want %v, stderr %q", test.args, code, got, test.want, stderr)
		}
	}
}

// TestPulseMistakes checks that a request that makes no sense gets an error
// that helps, and no output that could pass for a result.
func TestPulseMistakes(t *testing.T) {
	for args, want := range map[string]string{
		"nope":                                "there are: exploited_30d, vendor_risk",
		"exploited_30d firehose":              "--join firehose",
		"exploited_30d --where risk_score":    "in quotes", // what is left of an unquoted >
		"exploited_30d --where nope=1":        "the columns are: cve, url",
		"exploited_30d --where risk_score=x":  "holds numbers",
		"exploited_30d --where vendor>5":      "has no order",
		"exploited_30d --where cisa_kev>x":    "holds dates",
		"exploited_30d --where ransomware>no": "true or false",
		"exploited_30d --sort nope":           "the columns are",
		"exploited_30d --columns nope":        "the columns are",
		"exploited_30d --from 7d --date url":  "does not hold dates",
		"vendor_risk --from 7d":               "no column to filter by date",
		"vendor_risk --format ids":            "does not list vulnerabilities",
		"vendor_risk --join signals":          "one row per vulnerability",
		"vendor_risk --join exploited_30d":    "other way round",
		"vendor_risk --join firehose":         "no column in common",
		"--where a=1":                         "needs a metric",
	} {
		code, out, stderr := run(t, false, append([]string{"pulse"}, strings.Fields(args)...)...)
		if code != exitUsage || out != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q lacks %q", args, code, out, stderr, want)
		}
	}
	// An index that points elsewhere is a fault of the site, not of the user.
	if code, _, _ := run(t, false, "pulse", "evil"); code != exitUnavailable {
		t.Errorf("a path outside Pulse: exit code %d", code)
	}
	if code, out, _ := run(t, true, "pulse", "firehose"); code != exitUnavailable || out != "" {
		t.Errorf("site down: exit code %d, %q", code, out)
	}
}

// TestPulseCSV checks that values arrive as they were written, that text cannot
// act as a formula, and that a negative number is not mistaken for one.
func TestPulseCSV(t *testing.T) {
	_, out, _ := run(t, false, "pulse", "exploited_30d", "--join", "vendor_risk", "--format", "csv",
		"--columns", "cve,vendor,risk_score,ransomware,vendor_risk.index,source")
	want := "cve,vendor,risk_score,ransomware,vendor_risk.index,source\n" +
		"CVE-2024-0003,Acme,9.0,true,-0.5,\n" +
		"CVE-2024-0004,'=Evil\x1b[31m,100.0,false,,\n" + // raw, as in all CSV output: it is data, not for a terminal
		"CVE-2099-0001,Acme,50.5,false,-0.5,x\n" +
		"CVE-2099-0009,,,false,,\n"
	if out != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
}

// TestPulseJSON checks the parts scripts rely on: counts before and after
// filters, how joins went, numbers as numbers, and full page addresses.
func TestPulseJSON(t *testing.T) {
	_, out, _ := run(t, false, "pulse", "exploited_30d", "--join", "signals", "--where", "label=active", "--format", "json")
	var doc struct {
		Method  string
		Total   int `json:"rows_total"`
		Matched int `json:"rows_matched"`
		Joined  []struct {
			Table, Key string
			Matched    int
		}
		Rows []map[string]any
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Method == "" || doc.Total != 4 || doc.Matched != 1 || len(doc.Rows) != 1 || len(doc.Joined) != 1 {
		t.Fatalf("got %+v", doc)
	}
	if j := doc.Joined[0]; j.Table != "signals" || j.Key != "cve" || j.Matched != 2 {
		t.Errorf("joined: %+v", j)
	}
	row := doc.Rows[0]
	if link, _ := row["url"].(string); row["signals.epss"] != 0.5 || !strings.HasPrefix(link, "http") {
		t.Errorf("row: %v", row)
	}
	_, out, _ = run(t, false, "pulse", "exploited_30d", "--where", "vendor=nobody", "--format", "json")
	if !strings.Contains(out, `"rows": []`) || !strings.Contains(out, `"joined": []`) {
		t.Errorf("empty lists must be [], not null: %s", out)
	}
}

// TestPulseText checks that a table stays within the line width, is safe to
// print, and says what it leaves out.
func TestPulseText(t *testing.T) {
	_, out, _ := run(t, false, "pulse", "exploited_30d", "--limit", "2", "--join", "signals,vendor_risk")
	for _, want := range []string{"2 of 4 rows", "More columns", "Joined vendor_risk by vendor: it had something for 2 of 4 rows"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q", want)
		}
	}
	for line := range strings.Lines(out) {
		if len(strings.TrimSuffix(line, "\n")) > width {
			t.Errorf("too long: %q", line)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("an escape character reached the terminal")
	}
	if t.Failed() {
		t.Log(out)
	}
	// The latest week is the last row, which the usual limit would cut off.
	if _, out, _ := run(t, false, "pulse", "firehose"); !strings.Contains(out, "2098-12-29") {
		t.Errorf("the latest week is missing:\n%s", out)
	}
	if _, out, _ := run(t, false, "pulse", "vendor_risk", "--about"); !strings.Contains(out, "index   Index (number)") {
		t.Errorf("--about does not explain the columns:\n%s", out)
	}
}

// TestPulseWindow checks the warning that a metric does not reach back as far as
// was asked, and that "30d" on a list of 30 days does not cause it.
func TestPulseWindow(t *testing.T) {
	if _, _, stderr := run(t, false, "pulse", "exploited_30d", "--from", "60d"); !strings.Contains(stderr, "nothing before 2098-12-08") {
		t.Errorf("60 days: stderr %q", stderr)
	}
	if _, _, stderr := run(t, false, "pulse", "exploited_30d", "--from", "2098-12-07"); stderr != "" {
		t.Errorf("30 days: stderr %q", stderr)
	}
}

// TestPulseOutput checks that --output goes by the file's name, and that a
// failure leaves an earlier file alone.
func TestPulseOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.csv")
	// Returns what the file holds now.
	read := func() string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	code, out, _ := run(t, false, "pulse", "vendor_risk", "--output", path)
	if want := "vendor,index\nAcme,-0.5\nOther,7.0\n"; code != 0 || out != "" || read() != want {
		t.Errorf("exit code %d, stdout %q, file %q", code, out, read())
	}
	before := read()
	if code, _, _ := run(t, true, "pulse", "--output", path); code != exitUnavailable || read() != before {
		t.Errorf("site down: exit code %d, file %q", code, read())
	}
}
