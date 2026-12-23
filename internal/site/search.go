// Searching cve.cat's lists. Filters and orders are those of the Summaries and
// Records pages on cve.cat, so that a search gives the same answer in both
// places; where something looks odd below, it is usually to match them.
//
// The lists are three kinds of file: index.json (all reviewed summaries),
// records.json (recent records without one), and records/<year>.json (all
// records without one, by the year in the ID). Most of the work is to download
// only what a search needs, and to say what was left out.

package site

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// Which of cve.cat's two lists to search. On the site the two never share an
// entry, but cached copies of different ages can.
const (
	InAll       = "all"
	InSummaries = "summaries" // vulnerabilities with a reviewed summary
	InRecords   = "records"   // all others
)

// Orders. All but SortTitle put the highest or latest first.
const (
	SortPublished = "published"
	SortReviewed  = "reviewed"
	SortID        = "id"
	SortTitle     = "title"
	SortRisk      = "risk"
	SortRating    = "rating"
	SortCVSS      = "cvss"
	SortEPSS      = "epss"
	SortKEV       = "kev" // by the day it was added
)

// FirstYear is the earliest year in a CVE ID, and so the first year file.
const FirstYear = 1999

// Levels and Labels are in rising order, which "at least" filters rely on.
var (
	Levels = []string{"low", "medium", "high", "critical"}
	Labels = []string{"Reported", "Confirmed", "Active", "Widespread"}
)

// Query says what to search for. The zero value of a field does not filter.
// What a filter matches is the same as on cve.cat's Summaries and Records
// pages, where those have it.
type Query struct {
	In    string // InAll by default
	Words string // each must appear in the ID, title, products or summary

	Vendor      string // a product's name starts with these words
	MinRating   string // cve.cat rating, one of Levels; only summaries have one
	MinSeverity string // CVSS severity, one of Levels
	MinLabel    string // one of Labels
	KEV         bool   // in CISA KEV

	// Days, as 2006-01-02, inclusive.
	PublishedFrom, PublishedTo string
	ReviewedFrom, ReviewedTo   string

	// CVE ID years, inclusive; 0 and 0 for the recent records only. AllYears
	// also covers IDs without a year.
	FirstYear, LastYear int
	AllYears            bool

	Sort    string // by default SortReviewed in summaries, else SortPublished
	Reverse bool
}

// summariesOnly reports that no record without a summary can match, so that
// records need not be downloaded.
func (q *Query) summariesOnly() bool {
	return q.In == InSummaries || q.MinRating != "" || q.ReviewedFrom != "" || q.ReviewedTo != ""
}

// order returns the order to use, with the default filled in: newest first, by
// the date that the list being searched goes by.
func (q *Query) order() string {
	switch {
	case q.Sort != "":
		return q.Sort
	case q.In == InSummaries:
		return SortReviewed
	}
	return SortPublished
}

// Entry is one vulnerability in a list. Absent values are null or empty.
type Entry struct {
	ID          string   `json:"id"`
	Title       string   `json:"title,omitempty"`    // of a record without a summary
	Headline    string   `json:"headline,omitempty"` // of a summary
	TLDR        string   `json:"tldr,omitempty"`     // the summary in a few sentences
	Rating      string   `json:"rating,omitempty"`   // cve.cat's judgment, not CVSS
	Risk        *int     `json:"risk"`               // 0 to 100, from exploitation evidence
	Label       string   `json:"label,omitempty"`    // of the risk; empty while nobody reports exploitation
	CVSS        *float64 `json:"cvss"`
	EPSS        *float64 `json:"epss"` // chance of exploitation in 30 days, 0 to 1
	KEV         bool     `json:"kev"`
	KEVAdded    string   `json:"kev_added,omitempty"`
	ExploitedBy []string `json:"exploited_by,omitempty"` // who reports it, by the names in the data
	Published   string   `json:"published,omitempty"`
	ReviewedAt  string   `json:"reviewed_at,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	Products    []string `json:"products"` // "Vendor Product", or a package name; at most five
	URL         string   `json:"url"`
}

// Name returns what to call the vulnerability in a list: the headline of a
// summary, or the title of a record.
func (e *Entry) Name() string {
	if e.Headline != "" {
		return e.Headline
	}
	return e.Title
}

// Severity returns the CVSS severity as cve.cat's lists show it, or "" without
// a score. The bounds are those of CVSS 3 and 4
// (https://www.first.org/cvss/specification-document).
func (e *Entry) Severity() string {
	switch {
	case e.CVSS == nil || *e.CVSS <= 0:
		return ""
	case *e.CVSS >= 9:
		return "critical"
	case *e.CVSS >= 7:
		return "high"
	case *e.CVSS >= 4:
		return "medium"
	}
	return "low"
}

// Scope says what a search looked through.
type Scope struct {
	Summaries    int       `json:"summaries"`               // how many were looked through
	Records      int       `json:"records"`                 // likewise
	RecordsSince string    `json:"records_since,omitempty"` // of the recent records, when those were searched
	Years        []string  `json:"years,omitempty"`         // CVE ID years searched in full
	Built        time.Time `json:"generated_at"`            // when cve.cat made the newest file used
	// Missing says which records could match but were not searched, if any.
	Missing string `json:"not_searched,omitempty"`
	// Years to ask for (such as "all") to search those too.
	MissingYears string `json:"-"`
}

// listEntry is an entry as index.json and the records files write it. They
// call two fields something else than signals.csv and this program's output
// do. The fields here hide those of the same name in Entry while decoding.
type listEntry struct {
	Entry
	Rating string `json:"bucket"`
	Label  string `json:"risk_label"`
}

// list is any of the three kinds of file. Each has only some of the fields.
type list struct {
	Built     time.Time   `json:"generated_at"`
	Since     string      `json:"since"` // records.json only: it has all published from this day on
	Summaries []listEntry `json:"summaries"`
	Records   []listEntry `json:"records"`
}

// Search returns the vulnerabilities that match q, in order, and what was
// searched to find them.
func (s *Site) Search(q Query) ([]*Entry, *Scope, error) {
	scope := new(Scope)
	var found []*Entry
	seen := map[string]bool{} // IDs from all files so far, since files overlap
	match := q.matcher()
	// Takes in the entries of one file: skips those seen before, keeps those
	// that match, and returns how many were new.
	add := func(rows []listEntry) (n int) {
		for i := range rows {
			row := &rows[i]
			if seen[row.ID] {
				continue
			}
			seen[row.ID] = true
			n++
			row.Entry.Rating, row.Entry.Label = row.Rating, row.Label
			if match(&row.Entry) {
				e := row.Entry // a copy, so that the file's other rows can be freed
				e.URL = s.Fetch.BaseURL + "/" + e.ID + "/"
				found = append(found, &e)
			}
		}
		return n
	}

	// Summaries come first: a file of records may be a little older, and
	// still hold a record that has a summary by now.
	if q.In != InRecords {
		var l list
		if err := s.get("v1/index.json", &l); err != nil {
			return nil, nil, err
		}
		scope.Summaries, scope.Built = add(l.Summaries), l.Built
	}
	if !q.summariesOnly() {
		if err := s.searchRecords(&q, scope, add); err != nil {
			return nil, nil, err
		}
	}
	q.sort(found)
	return found, scope, nil
}

// searchRecords goes through the records without a summary. It works out which
// files q needs, passes their entries to add, and notes in scope what it read
// and what it left out.
func (s *Site) searchRecords(q *Query, scope *Scope, add func([]listEntry) int) error {
	now := s.Fetch.Now().UTC().Year() // the last year there can be a file for
	first, last, all := q.FirstYear, q.LastYear, q.AllYears
	other := all // the file of IDs without a year, such as GHSA IDs
	if all {
		first, last = FirstYear, now
	}
	// No years were asked for. records.json covers recent records; the switch
	// then decides whether older ones are needed as well.
	if first == 0 {
		// The recent records: all that were published since some day, and older
		// ones recently added to CISA KEV.
		var l list
		if err := s.get("v1/records.json", &l); err != nil {
			return err
		}
		scope.Records, scope.RecordsSince, scope.Built = add(l.Records), l.Since, l.Built
		// Note: the order of these cases matters.
		switch id := q.wordsYear(now); {
		// Searching for one CVE ID should find it, however old it is.
		case id != 0:
			first, last = id, id
		case q.PublishedFrom >= l.Since: // the recent records have them all; never true without a date
		// No dates, or only a last one. Reading every year for that would be
		// 20 MB, so leave it to the user to ask.
		case q.PublishedFrom == "":
			scope.Missing = fmt.Sprintf("records published before %s, unless recently added to CISA KEV", l.Since)
			scope.MissingYears = "2021, 2019-2022 or all"
		default:
			// Files are by the year in the ID, which is often the year before
			// publication and can be any earlier one.
			first = max(FirstYear, yearOf(q.PublishedFrom)-1)
			last = now
			if q.PublishedTo != "" {
				last = min(now, yearOf(q.PublishedTo))
			}
			other = true
			if first > FirstYear {
				scope.Missing = fmt.Sprintf("records with an ID from before %d but published in this period", first)
				scope.MissingYears = "all"
			}
		}
	}
	if first == 0 { // the recent records were enough
		return nil
	}
	// Read one file per year. This only keeps matches in memory, not whole
	// files.
	for y := first; y <= last; y++ {
		if err := s.searchYear(strconv.Itoa(y), y == now, scope, add); err != nil {
			return err
		}
	}
	if other {
		return s.searchYear("other", false, scope, add)
	}
	return nil
}

// searchYear goes through one file of older records, passing its entries to
// add and noting it in scope. year is part of the file's name, so it can also
// be "other". With mayBeMissing it is fine if the file does not exist, as that
// of the current year may not in the first days of January.
func (s *Site) searchYear(year string, mayBeMissing bool, scope *Scope, add func([]listEntry) int) error {
	path := "v1/records/" + year + ".json"
	// Only a file that may be missing goes through the limit on such lookups;
	// the others must still work when that is reached.
	get := s.Fetch.Get
	if mayBeMissing {
		get = s.Fetch.GetUncertain
	}
	f, err := get(path)
	if errors.Is(err, fetch.ErrNotFound) {
		if mayBeMissing {
			return nil
		}
		return &fetch.Unavailable{URL: s.Fetch.BaseURL + "/" + path, Reason: err.Error()}
	}
	if err != nil {
		return err
	}
	s.warn(f.Warning)
	var l list
	if err := decode(f, &l); err != nil {
		return err
	}
	scope.Records += add(l.Records)
	scope.Years = append(scope.Years, year)
	// Year files are only rebuilt when they change, so an old one says nothing
	// about how fresh the data is. Report the newest.
	if l.Built.After(scope.Built) {
		scope.Built = l.Built
	}
	return nil
}

// wordsYear returns the year of a CVE ID among the words searched for, or 0.
// now is the current year; a later one has no file.
func (q *Query) wordsYear(now int) int {
	id, ok := NormalizeID(q.Words)
	// The words together were tried first, as an ID can be typed as "cve 2021
	// 44228". They are not one, so look at each word.
	if !ok {
		for _, w := range strings.Fields(q.Words) {
			if id, ok = NormalizeID(w); ok && strings.HasPrefix(id, "CVE-") {
				break
			}
		}
	}
	if y := idYear(id); ok && y >= FirstYear && y <= now {
		return y
	}
	return 0
}

// yearOf returns the year of a date such as 2006-01-02. It must have at least
// four characters.
func yearOf(day string) int {
	y, _ := strconv.Atoi(day[:4]) // 0 if it is no number
	return y
}

// idYear returns the year in a CVE ID, or 0 for any other ID.
func idYear(id string) int {
	if len(id) > 8 && strings.HasPrefix(id, "CVE-") {
		return yearOf(id[4:])
	}
	return 0
}

// matcher returns a function that reports whether an entry matches q. It
// prepares the words once, as that function runs for up to half a million
// entries.
func (q *Query) matcher() func(*Entry) bool {
	words := strings.Fields(strings.ToLower(q.Words))
	vendor := nameWords(q.Vendor)
	// Compares places on a scale. A value that is empty or unknown has index
	// -1, so it never passes a filter.
	atLeast := func(scale []string, value, least string) bool {
		return least == "" || slices.Index(scale, value) >= slices.Index(scale, least)
	}
	// Compares days as text, which works for this form of date. Timestamps are
	// cut to their day, so that the last day counts in full.
	within := func(date, from, to string) bool {
		d := date[:min(len(date), 10)]
		return (from == "" || d >= from) && (to == "" || d <= to)
	}
	// Cheap checks come first, and the text search last.
	return func(e *Entry) bool {
		if q.KEV && !e.KEV ||
			!atLeast(Levels, e.Rating, q.MinRating) ||
			!atLeast(Levels, e.Severity(), q.MinSeverity) ||
			!atLeast(Labels, e.Label, q.MinLabel) ||
			!within(e.Published, q.PublishedFrom, q.PublishedTo) ||
			!within(e.ReviewedAt, q.ReviewedFrom, q.ReviewedTo) {
			return false
		}
		if y := idYear(e.ID); q.FirstYear != 0 && (y < q.FirstYear || y > q.LastYear) {
			return false
		}
		// One matching product is enough. The lists have no vendor field, but
		// put the vendor in front of the product's name.
		if len(vendor) > 0 && !slices.ContainsFunc(e.Products, func(p string) bool { return hasPrefix(nameWords(p), vendor) }) {
			return false
		}
		if len(words) == 0 {
			return true
		}
		// The same fields in the same order as on cve.cat. A word may match
		// part of a longer one, so "ssl" finds OpenSSL.
		text := strings.ToLower(strings.Join([]string{e.ID, strings.Join(e.Aliases, " "), e.Name(),
			strings.Join(e.Products, " "), e.TLDR}, " "))
		for _, w := range words {
			if !strings.Contains(text, w) {
				return false
			}
		}
		return true
	}
}

// nameWords splits a name into words for comparison, ignoring case and
// punctuation. The lists write a product as "Vendor Product", where the vendor
// can be "n/a"; that is left out, so that the product's name can match.
func nameWords(s string) []string {
	// Split at everything that is neither a letter nor a digit: "Intel(R)"
	// becomes "intel" and "r".
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	if len(words) > 2 && words[0] == "n" && words[1] == "a" {
		return words[2:]
	}
	return words
}

// hasPrefix reports whether words starts with all of prefix. Comparing whole
// words keeps "go" from matching Google.
func hasPrefix(words, prefix []string) bool {
	return len(words) >= len(prefix) && slices.Equal(words[:len(prefix)], prefix)
}

// sort puts entries in the order q asks for, as cve.cat's lists do: those
// without a value last, whichever the direction, and equal ones latest first,
// then by ID.
func (q *Query) sort(entries []*Entry) {
	order := q.order()
	// The date that breaks ties: what "latest" means in the list searched.
	recency := func(e *Entry) string {
		if q.In == InSummaries {
			return e.ReviewedAt
		}
		return e.Published
	}
	// A rating as a number: 0 for none, up to 4 for critical. compare takes
	// pointers, for values that can be missing.
	level := func(e *Entry) *int { n := slices.Index(Levels, e.Rating) + 1; return &n }
	// Makes an empty text a missing value, so that it sorts last.
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	desc := order != SortTitle
	if q.Reverse {
		desc = !desc
	}
	// Compares two entries by the order asked for only, without breaking ties.
	primary := func(a, b *Entry) int {
		switch order {
		case SortID:
			x, y := idNumber(a.ID), idNumber(b.ID)
			return compare(&x, &y, desc)
		case SortTitle:
			return compare(text(strings.ToLower(a.Name())), text(strings.ToLower(b.Name())), desc)
		case SortRisk:
			return compare(a.Risk, b.Risk, desc)
		case SortRating:
			// Within a rating, a missing CVSS score counts as 0.
			return cmp.Or(compare(level(a), level(b), desc), compare(orZero(a.CVSS), orZero(b.CVSS), desc))
		case SortCVSS:
			return compare(a.CVSS, b.CVSS, desc)
		case SortEPSS:
			return compare(a.EPSS, b.EPSS, desc)
		case SortKEV:
			return compare(text(a.KEVAdded), text(b.KEVAdded), desc)
		case SortReviewed:
			return compare(text(a.ReviewedAt), text(b.ReviewedAt), desc)
		}
		return compare(text(a.Published), text(b.Published), desc)
	}
	// cmp.Or takes the first of these that is not 0. The sort is stable, so
	// that entries equal in all three stay as in the files, and every run
	// gives the same order.
	slices.SortStableFunc(entries, func(a, b *Entry) int {
		return cmp.Or(primary(a, b), cmp.Compare(recency(b), recency(a)), cmp.Compare(idNumber(b.ID), idNumber(a.ID)))
	})
}

// compare orders two values that may be missing (nil): negative when a comes
// first, as for cmp.Compare. desc puts the higher first, but a missing one is
// last either way.
func compare[T cmp.Ordered](a, b *T, desc bool) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	case desc:
		return cmp.Compare(*b, *a)
	}
	return cmp.Compare(*a, *b)
}

// orZero returns f, or a pointer to 0 when it is nil.
func orZero(f *float64) *float64 {
	if f == nil {
		return new(float64)
	}
	return f
}

// idNumber returns a number that sorts CVE IDs by year, then number. As text,
// CVE-2026-10000 would come before CVE-2026-9999. Other IDs get -1 and come
// below them.
func idNumber(id string) int64 {
	year, number, ok := strings.Cut(strings.TrimPrefix(id, "CVE-"), "-")
	y, err1 := strconv.ParseInt(year, 10, 64)
	n, err2 := strconv.ParseInt(number, 10, 64)
	if !ok || err1 != nil || err2 != nil {
		return -1
	}
	return y*1e9 + n // leaves room for nine digits after the year; today's have at most seven
}
