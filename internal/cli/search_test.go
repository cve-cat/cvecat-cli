// Tests of the search command: its flags and output formats. What a search
// matches is tested in the site package. The fake site is in show_test.go.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestSearchText checks that text output says what it left out (by the limit,
// and by what was searched), and that finding nothing is not an error.
func TestSearchText(t *testing.T) {
	code, out, stderr := run(t, false, "search", "--limit", "1")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	for _, want := range []string{"CVE-2099-0002        12 ", "    =Evil title", "1 of 2 matches",
		"1 reviewed summaries and 1 records", "Not searched: records published before 2098-10-07"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("an escape character reached the terminal")
	}
	if code, out, _ := run(t, false, "search", "nothing-like-this"); code != 0 || !strings.HasPrefix(out, "No matches.") {
		t.Errorf("no matches: exit code %d, %q", code, out)
	}
}

// TestSearchFormats checks the formats meant for scripts: safe CSV cells,
// clean lists of IDs, and JSON that has its fields even without matches.
func TestSearchFormats(t *testing.T) {
	_, out, stderr := run(t, false, "search", "--format", "csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) != 3 || len(rows[1]) != len(entryColumns) || !strings.HasPrefix(rows[1][11], "'=Evil") {
		t.Errorf("csv: %v, %q", err, rows)
	}
	if !strings.Contains(stderr, "not searched") {
		t.Errorf("csv: nothing on stderr says that older records were left out: %q", stderr)
	}
	// The recent records cover 30 days in full, so nothing was left out and
	// stderr must stay silent. A cron job would mail it every time.
	if _, out, stderr := run(t, false, "search", "--from", "30d", "--format", "ids"); out != "CVE-2099-0002\nCVE-2099-0001\n" || stderr != "" {
		t.Errorf("ids: %q, stderr %q", out, stderr)
	}
	_, out, _ = run(t, false, "search", "nothing-like-this", "--format", "json")
	var doc struct {
		Total   *int // pointers and slices, to tell "missing" from 0 or []
		Results []any
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Total == nil || doc.Results == nil {
		t.Errorf("json: %v, %s", err, out)
	}
}

// TestSearchOutage checks that an outage cannot be mistaken for "no matches".
func TestSearchOutage(t *testing.T) {
	if code, out, _ := run(t, true, "search", "x"); code != exitUnavailable || out != "" {
		t.Errorf("exit code %d, stdout %q", code, out)
	}
}

// TestSearchFlags checks that flags which make no sense are refused, rather
// than giving an empty result, and that a number of days is counted back
// across a new year.
func TestSearchFlags(t *testing.T) {
	// Each of these is a mistake of its own.
	for _, args := range [][]string{
		{"--from", "yesterday"}, {"--from", "2026-13-01"}, {"--from", "2026-02-02", "--to", "2026-02-01"},
		{"--rating", "severe"}, {"--in", "records", "--rating", "high"}, {"--in", "records", "--sort", "reviewed"},
		{"--year", "1998"}, {"--year", "2022-2021"}, {"--year", "2100"}, {"--sort", ""}, {"--limit", "-1"},
	} {
		if code, out, _ := run(t, false, append([]string{"search"}, args...)...); code != exitUsage || out != "" {
			t.Errorf("%q: exit code %d, stdout %q", args, code, out)
		}
	}
	var got string
	a := &app{}
	fs := a.flags("x", "")
	dateFlag(fs, &got, "from", "", time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC))
	if err := fs.Parse([]string{"--from", "7d"}); err != nil || got != "2025-12-27" {
		t.Errorf("7d is %q, %v", got, err)
	}
}
