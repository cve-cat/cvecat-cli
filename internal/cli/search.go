// The search command: finds vulnerabilities by words, vendor, dates, severity
// and exploitation. This file turns flags into a site.Query and prints the
// matches; the searching itself is in the site package.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/site"
)

// textLimit is how many matches text output shows unless told otherwise, as on
// cve.cat. Other formats give all, because a script cannot see that something
// is missing.
const textLimit = 25

// searchAbout is the text of "cvecat search -h" between the usage line and the
// flags.
const searchAbout = `Search cve.cat's reviewed summaries and recent records (the last 90 days).
Every word must appear in the ID, title, products or summary. All filters
given must match; without words or filters, the newest are listed.

A DATE is 2026-12-31, or a number of days ago, such as 7d. Days are in UTC.
A LEVEL is critical, high, medium or low, and includes those above it.

Older records are in one file per CVE ID year, up to 5 MB each to download:
--year 2021, --year 2019-2022 or --year all searches those.

Examples:
  cvecat search fortinet --exploited --year all
  cvecat search --vendor microsoft --severity critical --from 7d
  cvecat search --rating high --reviewed-from 7d --format csv
  cvecat search log4j --year 2021 --sort risk
  cvecat show $(cvecat search citrix --kev --format ids)`

// search runs the search command with the arguments after its name, and
// returns the exit code. Finding nothing is a valid answer, so that is exitOK
// too.
func (a *app) search(args []string) int {
	var q site.Query
	now := a.now().UTC() // cve.cat's dates are in UTC, so "today" must be too
	fs := a.flags("search [WORD...] [flags]", searchAbout)
	out := formatFlag(fs, "text", "json", "csv", "ids")
	in := choiceFlag(fs, "in", "which `list` to search", site.InAll, site.InSummaries, site.InRecords)
	fs.StringVar(&q.Vendor, "vendor", "", "products whose name starts with this `name`, such as \"palo alto\"")
	levelFlag(fs, &q.MinRating, "rating", "cve.cat rating of this `LEVEL` or above (only summaries have one)", site.Levels)
	levelFlag(fs, &q.MinSeverity, "severity", "CVSS severity of this `LEVEL` or above", site.Levels)
	levelFlag(fs, &q.MinLabel, "label", "risk `label` Reported, Confirmed, Active or Widespread, or above", site.Labels)
	exploited := fs.Bool("exploited", false, "exploitation is going on now: --label Active")
	fs.BoolVar(&q.KEV, "kev", false, "listed in CISA KEV")
	dateFlag(fs, &q.PublishedFrom, "from", "published on this `DATE` or later", now)
	dateFlag(fs, &q.PublishedTo, "to", "published on this `DATE` or earlier", now)
	dateFlag(fs, &q.ReviewedFrom, "reviewed-from", "summary approved on this `DATE` or later", now)
	dateFlag(fs, &q.ReviewedTo, "reviewed-to", "summary approved on this `DATE` or earlier", now)
	// One flag that sets three fields of the query.
	fs.Func("year", "only CVE IDs of this `year`, years (2019-2022), or all, however old", func(s string) error {
		return parseYears(&q, s, now.Year())
	})
	order := choiceFlag(fs, "sort", "`order`, highest or latest first (default published, or reviewed with --in summaries)",
		"", site.SortPublished, site.SortReviewed, site.SortRisk, site.SortRating, site.SortCVSS, site.SortEPSS,
		site.SortKEV, site.SortID, site.SortTitle)
	fs.BoolVar(&q.Reverse, "reverse", false, "reverse the order")
	limit := limitFlag(fs)

	words, code, done := a.parse(fs, args)
	if done {
		return code
	}
	q.In, q.Sort, q.Words = in.value, order.value, strings.Join(words, " ")
	if *exploited {
		q.MinLabel = atLeastActive(q.MinLabel)
	}
	// These combinations can never match, which a user would take for "nothing
	// found". An error tells them why instead.
	onlySummaries := q.MinRating != "" || q.ReviewedFrom != "" || q.ReviewedTo != "" ||
		q.Sort == site.SortRating || q.Sort == site.SortReviewed
	switch {
	case q.PublishedFrom != "" && q.PublishedTo != "" && q.PublishedFrom > q.PublishedTo:
		return a.usageError("--from is after --to")
	case q.ReviewedFrom != "" && q.ReviewedTo != "" && q.ReviewedFrom > q.ReviewedTo:
		return a.usageError("--reviewed-from is after --reviewed-to")
	case q.In == site.InRecords && onlySummaries:
		return a.usageError("the records list has no cve.cat ratings or review dates; leave out --in records")
	}

	hits, scope, err := a.connect().Search(q)
	if err != nil {
		return a.failed(err)
	}
	total := len(hits) // before the limit, to tell the user what was left out
	hits = limited(hits, *limit, out.value)

	switch out.value {
	case "json":
		if hits == nil {
			hits = []*site.Entry{} // so that JSON has [], which scripts can loop over, and not null
		}
		enc := json.NewEncoder(a.stdout)
		// Go escapes <, > and & for use inside web pages. Here that would only
		// make titles hard to read and grep.
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		enc.Encode(struct {
			Searched *site.Scope   `json:"searched"`
			Total    int           `json:"total"`
			Results  []*site.Entry `json:"results"`
		}{scope, total, hits})
		return exitOK
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write(entryColumns)
		for _, e := range hits {
			w.Write(entryRow(e))
		}
		w.Flush()
	case "ids":
		for _, e := range hits {
			fmt.Fprintln(a.stdout, clean(e.ID))
		}
	default:
		writeEntries(a.stdout, &q, hits, total, scope)
		return exitOK
	}
	// Text and JSON have said this in their output. In CSV and ID lists there
	// is no place for it, so it goes to stderr.
	if scope.Missing != "" {
		a.log("not searched: %s; --year %s adds them", scope.Missing, scope.MissingYears)
	}
	return exitOK
}

// entryColumns are the columns of CSV output. The names that "show --format
// csv" also has mean the same as there.
var entryColumns = []string{
	"id", "rating", "label", "risk", "epss", "kev_added", "exploited_by", "cvss", "cvss_severity",
	"published", "reviewed", "title", "headline", "products", "url",
}

// entryRow returns a match as a CSV row, in the order of entryColumns. A value
// the match does not have is an empty cell.
func entryRow(e *site.Entry) []string {
	risk, epss, cvss := "", "", "" // empty is "not scored", which is not the same as 0
	if e.Risk != nil {
		risk = strconv.Itoa(*e.Risk)
	}
	if e.EPSS != nil {
		epss = strconv.FormatFloat(*e.EPSS, 'f', -1, 64)
	}
	if e.CVSS != nil {
		cvss = strconv.FormatFloat(*e.CVSS, 'f', 1, 64)
	}
	row := []string{e.ID, e.Rating, e.Label, risk, epss, e.KEVAdded, strings.Join(e.ExploitedBy, ";"), cvss, e.Severity(),
		day(e.Published), day(e.ReviewedAt), e.Title, e.Headline, strings.Join(e.Products, ";"), e.URL}
	for i := range row {
		row[i] = cell(row[i])
	}
	return row
}

// writeEntries prints matches to w as text: a table, then how many of the
// total it shows and what was searched. hits are the matches to show, and
// total is how many there were before the limit.
func writeEntries(w io.Writer, q *site.Query, hits []*site.Entry, total int, scope *site.Scope) {
	// Show the date the list is sorted by, or the order would look random.
	reviewed := q.Sort == site.SortReviewed || q.Sort == "" && q.In == site.InSummaries
	if len(hits) > 0 {
		date := "PUBLISHED"
		if reviewed {
			date = "REVIEWED"
		}
		// The title goes on a line of its own: next to these columns, 80
		// characters leave no room for it.
		const line = "%-20s %-14s %4s %6s  %-3s %-8s  %s\n"
		fmt.Fprintf(w, line, "ID", "RISK", "CVSS", "EPSS", "KEV", "RATING", date)
		// Two lines or more per match: the facts in columns, then the title.
		// Scripts should use CSV instead: the risk column can hold one word or
		// two.
		for _, e := range hits {
			risk, cvss, epss, kev, rating := "-", "-", "-", "-", "-"
			if e.Risk != nil {
				risk = strings.TrimSpace(strconv.Itoa(*e.Risk) + " " + e.Label)
			} else if e.Label != "" {
				risk = e.Label
			}
			if e.CVSS != nil {
				cvss = strconv.FormatFloat(*e.CVSS, 'f', 1, 64)
			}
			if e.EPSS != nil {
				epss = percent(*e.EPSS)
			}
			if e.KEV {
				kev = "yes"
			}
			if e.Rating != "" {
				rating = e.Rating
			}
			date := e.Published
			if reviewed {
				date = e.ReviewedAt
			}
			fmt.Fprintf(w, line, clean(e.ID), clean(risk), cvss, epss, kev, clean(rating), clean(day(date)))
			wrap(w, "    ", e.Name())
		}
		fmt.Fprintln(w)
	}

	// What the table left out.
	switch {
	case total == 0:
		fmt.Fprintln(w, "No matches.")
	case len(hits) < total:
		fmt.Fprintf(w, "%d of %s; --limit 0 shows all.\n", len(hits), matches(total))
	default:
		fmt.Fprintf(w, "%s.\n", matches(total))
	}
	// Then what was searched. Without it, "No matches" could be taken for an
	// all-clear, when it can also mean that the record is older than the lists
	// searched.
	var parts []string
	if scope.Summaries > 0 {
		parts = append(parts, fmt.Sprintf("%d reviewed summaries", scope.Summaries))
	}
	if scope.Records > 0 {
		text := fmt.Sprintf("%d records", scope.Records)
		// Where the records came from: the recent ones, files by ID year, or
		// both.
		var from []string
		if scope.RecordsSince != "" {
			from = append(from, "published since "+scope.RecordsSince)
		}
		if n := len(scope.Years); q.AllYears {
			from = append(from, "every ID year")
		} else if n > 3 { // too many to list
			from = append(from, fmt.Sprintf("%d ID years", n))
		} else if n > 0 {
			from = append(from, "ID year "+strings.Join(scope.Years, ", "))
		}
		parts = append(parts, text+" ("+strings.Join(from, "; ")+")")
	}
	wrap(w, "", "Searched "+strings.Join(parts, " and ")+". Data built "+stamp(scope.Built)+".")
	if scope.Missing != "" {
		wrap(w, "", "Not searched: "+scope.Missing+". Add them with --year "+scope.MissingYears+".")
	}
}

// matches returns "1 match", "2 matches" and so on. plural only adds an "s".
func matches(n int) string {
	if n == 1 {
		return "1 match"
	}
	return strconv.Itoa(n) + " matches"
}

// limitFlag adds the --limit flag to fs and returns its value: a number, 0 for
// all, or -1 when it was not given, as the default depends on the format.
func limitFlag(fs *flag.FlagSet) *int {
	limit := -1
	fs.Func("limit", "show at most this `number`; 0 for all (default 25 as text, otherwise all)", func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 { // -1 must not get through, as it has a meaning here
			return errors.New("must be a number, 0 or more")
		}
		limit = n
		return nil
	})
	return &limit
}

// limited returns the first of rows, as many as limit (from limitFlag) allows in
// this output format.
func limited[T any](rows []T, limit int, format string) []T {
	if limit == -1 && format == "text" {
		limit = textLimit
	}
	if limit > 0 && len(rows) > limit {
		return rows[:limit]
	}
	return rows
}

// atLeastActive returns the label that --exploited asks for, given the one of
// --label ("" if not given): "Active", or a stricter one.
func atLeastActive(label string) string {
	if slices.Index(site.Labels, label) < slices.Index(site.Labels, "Active") {
		return "Active"
	}
	return label
}

// levelFlag adds a flag to fs that takes a word of a scale, such as
// site.Levels, in any case. It stores the word in target as the scale spells
// it, because the search compares exactly.
func levelFlag(fs *flag.FlagSet, target *string, name, about string, scale []string) {
	fs.Var(&level{target, scale}, name, about)
}

// level is the value of a flag made by levelFlag. It implements flag.Value.
type level struct {
	target *string
	scale  []string
}

// Words returns the words of the scale, for completion.
func (l *level) Words() []string { return l.scale }

// String returns "": such flags have no default to show.
func (l *level) String() string { return "" }

// Set takes the word given on the command line, or returns an error that lists
// the allowed ones.
func (l *level) Set(s string) error {
	for _, word := range l.scale {
		if strings.EqualFold(word, s) {
			*l.target = word
			return nil
		}
	}
	return fmt.Errorf("must be one of %s", strings.Join(l.scale, ", "))
}

// daysAgo matches a number of days, such as "7d". Five digits reach back far
// beyond the first CVE, and keep the number small enough to convert.
var daysAgo = regexp.MustCompile(`^(\d{1,5})d$`)

// parseDay returns a date as 2006-01-02, given one, or a number of days before
// now such as "7d". ok is false if s is neither. "7d" is there for scheduled
// jobs, as working out a date takes a different command on every system.
func parseDay(s string, now time.Time) (day string, ok bool) {
	if m := daysAgo.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1]) // cannot fail: the pattern allows only digits, and few
		return now.AddDate(0, 0, -n).Format(time.DateOnly), true
	}
	t, err := time.Parse(time.DateOnly, s)
	// Dates are compared as text, which only works when all years have four
	// digits and no leading zero.
	return s, err == nil && t.Year() >= 1000
}

// dateFlag adds a flag to fs that takes a date as parseDay does, and stores it
// in target as 2006-01-02.
func dateFlag(fs *flag.FlagSet, target *string, name, about string, now time.Time) {
	fs.Func(name, about, func(s string) error {
		day, ok := parseDay(s, now)
		if !ok {
			return errors.New("must be a date such as 2026-12-31, or a number of days ago such as 7d")
		}
		*target = day
		return nil
	})
}

// parseYears reads the value of --year into q: a year, a range such as
// "2019-2022", or "all". now is the current year, the latest that can exist.
// It returns an error that says what is allowed.
func parseYears(q *site.Query, s string, now int) error {
	q.FirstYear, q.LastYear, q.AllYears = 0, 0, s == "all" // the flag may be given twice; the last counts
	if q.AllYears {
		return nil
	}
	first, last, isRange := strings.Cut(s, "-")
	if !isRange {
		last = first // a single year is a range of one
	}
	a, err1 := strconv.Atoi(first)
	b, err2 := strconv.Atoi(last)
	if err1 != nil || err2 != nil || a < site.FirstYear || b > now || a > b {
		return fmt.Errorf("must be a year from %d to %d, a range such as 2019-2022, or all", site.FirstYear, now)
	}
	q.FirstYear, q.LastYear = a, b
	return nil
}
