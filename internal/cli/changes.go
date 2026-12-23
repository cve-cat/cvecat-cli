// The changes command: which vulnerabilities got worse lately. With --cursor it
// lists each change once over all runs, for scheduled jobs.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/site"
)

// changesAbout is the text of "cvecat changes -h" between the usage line and
// the flags.
const changesAbout = `Show which vulnerabilities got worse lately: added to CISA KEV, newly used in
ransomware campaigns, a higher risk label, a jump in EPSS or in the risk score.
cve.cat keeps 30 days of changes, for vulnerabilities with a signal. With IDs,
show only changes to those.

--cursor FILE is for scheduled jobs. The file remembers what was listed, and
each run lists only what is new. The first run makes the file, and lists what
--since says. When nothing is new, text output is empty. Use one file per job,
as changes that a filter leaves out count as seen too.

Kinds: kev, ransomware, tier (risk label), epss, risk (score).

Examples:
  cvecat changes --since 24h
  cvecat changes --kind kev,tier --vendor microsoft,cisco
  cvecat changes --exploited --cursor ~/.local/state/cvecat-job.json
  cvecat changes --format csv --since 30d > changes.csv`

// changes runs the changes command with the arguments after its name, and
// returns the exit code.
func (a *app) changes(args []string) int {
	now := a.now().UTC()
	flags := a.flags("changes [ID...] [flags]", changesAbout)
	out := formatFlag(flags, "text", "json", "csv", "ids")
	since := now.AddDate(0, 0, -7)
	sinceGiven := false
	sinceFlag(flags, &since, &sinceGiven, "only changes of this `DATE` or later, or of the last hours, such as 24h (default 7d)", now)
	cursorPath := flags.String("cursor", "", "list only what is not in this `file` yet, then add it")
	var kinds, vendors []string
	listFlag(flags, &kinds, "kind", "only these `kinds` of change")
	listFlag(flags, &vendors, "vendor", "only products of these vendors, by `name` or part of it")
	var minLabel, minRating string
	levelFlag(flags, &minLabel, "label", "risk `label` now is Reported, Confirmed, Active or Widespread, or above", site.Labels)
	exploited := flags.Bool("exploited", false, "exploitation is going on now: --label Active")
	kev := flags.Bool("kev", false, "listed in CISA KEV now")
	levelFlag(flags, &minRating, "rating", "cve.cat rating of this `LEVEL` or above", site.Levels)
	fail := flags.Bool("fail", false, "exit with code 1 if anything is listed")
	limit := limitFlag(flags)

	args, code, done := a.parse(flags, args)
	if done {
		return code
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var ids []string
	for _, arg := range args {
		id, ok := site.NormalizeID(arg)
		if !ok {
			return a.usageError("%q is not a vulnerability ID such as CVE-2024-3400", arg)
		}
		ids = append(ids, id)
	}
	for _, v := range vendors {
		if !strings.ContainsFunc(v, isWordRune) { // it would fit every vendor
			return a.usageError("--vendor %q has no letters or digits", v)
		}
	}
	if *exploited {
		minLabel = atLeastActive(minLabel)
	}
	var seen *cursor
	if given["cursor"] {
		// What a limit leaves out would count as seen, and never show up.
		if given["limit"] {
			return a.usageError("--limit cannot go with --cursor, as what it leaves out would never be listed")
		}
		*limit = 0
		var err error
		if seen, err = openCursor(*cursorPath); err != nil {
			a.log("--cursor: %v", err)
			return exitFailure
		}
	}

	list, err := a.connect().Changes()
	if err != nil {
		return a.failed(err)
	}
	for _, kind := range kinds {
		// The site may have added a kind that this version does not know.
		if !slices.Contains(site.ChangeKinds, kind) && !slices.ContainsFunc(list.Changes, func(c *site.Change) bool { return c.Kind == kind }) {
			return a.usageError("--kind: there is no %q; the kinds are %s", kind, strings.Join(site.ChangeKinds, ", "))
		}
	}
	// Say so if the list does not reach back as far as asked.
	start, err := time.Parse(time.DateOnly, list.Start())
	if err == nil {
		switch {
		case seen != nil && !seen.first && seen.Updated.Before(start):
			a.log("warning: the last run was on %s, and changes before %s are not listed any more", day(seen.Updated.Format(time.DateOnly)), list.Start())
		case (seen == nil || seen.first) && sinceGiven && since.Before(start):
			a.log("warning: cve.cat lists changes from %s on", list.Start())
		}
	}

	found := []*site.Change{}
	// Keep what is new and passes every filter.
	for _, c := range list.Changes {
		if seen != nil && !seen.first {
			if seen.has(c) {
				continue
			}
		} else if c.At.Before(since) {
			continue
		}
		if len(ids) > 0 && !slices.Contains(ids, c.ID) || len(kinds) > 0 && !slices.Contains(kinds, c.Kind) ||
			!c.Passes(*kev, minLabel) || slices.Index(site.Levels, c.Rating) < slices.Index(site.Levels, minRating) ||
			len(vendors) > 0 && !slices.ContainsFunc(vendors, func(v string) bool { return list.OfVendor(c, v) }) {
			continue
		}
		found = append(found, c)
	}
	total := len(found)
	found = limited(found, *limit, out.value)

	switch out.value {
	case "json":
		writeJSON(a.stdout, struct {
			Built   time.Time      `json:"generated_at"`
			Start   string         `json:"listed_since"` // the first day cve.cat has changes of
			Total   int            `json:"total"`
			Results []*site.Change `json:"results"`
		}{list.Built, list.Start(), total, found})
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write(append([]string{"at", "kind", "change", "from", "to", "products"}, factColumns...))
		for _, c := range found {
			row := []string{c.At.UTC().Format(time.RFC3339), c.Kind, c.Text, plainJSON(c.From), plainJSON(c.To), strings.Join(c.Products, ";")}
			for i := range row {
				row[i] = cell(row[i])
			}
			w.Write(append(row, factRow(&c.Facts)...))
		}
		w.Flush()
	case "ids":
		var done []string // one vulnerability can have several changes
		for _, c := range found {
			if !slices.Contains(done, c.ID) {
				done = append(done, c.ID)
				fmt.Fprintln(a.stdout, clean(c.ID))
			}
		}
	default:
		// Cron mails whatever a job prints, so nothing new prints nothing.
		if seen == nil || total > 0 {
			writeChanges(a.stdout, found, total, list.Built)
		}
	}
	if seen != nil {
		// Only what has been written out may count as seen. After an error the
		// next run lists it again: twice is better than never.
		if a.stdout.Flush() != nil {
			return exitFailure // run reports the error
		}
		if err := seen.save(list.Changes, now); err != nil {
			a.log("--cursor: %v; the next run will list the same again", err)
			return exitFailure
		}
	}
	if *fail && total > 0 {
		return exitMatch
	}
	return exitOK
}

// isWordRune reports whether a character is one that names are compared by.
func isWordRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

// plainJSON returns a JSON value as a cell of a table: text without its quotes,
// and nothing for null.
func plainJSON(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil { // null leaves it empty
		return s
	}
	return string(raw)
}

// writeChanges prints changes to w as text, with those of one vulnerability
// together. total is how many there were before the limit.
func writeChanges(w io.Writer, found []*site.Change, total int, built time.Time) {
	groups := map[string][]*site.Change{}
	var order []string // by the latest change, as the list is
	for _, c := range found {
		if groups[c.ID] == nil {
			order = append(order, c.ID)
		}
		groups[c.ID] = append(groups[c.ID], c)
	}
	if len(order) > 0 {
		writeFactsHeading(w)
	}
	for _, id := range order {
		c := groups[id][0]
		writeFactsLine(w, &c.Facts)
		about := c.Headline
		if about == "" {
			about = some(c.Products, 3)
		}
		if about != "" {
			wrap(w, "    ", about)
		}
		for _, c := range groups[id] {
			wrap(w, "    "+c.At.UTC().Format("2006-01-02 15:04")+"  ", c.Text)
		}
	}
	if len(order) > 0 {
		fmt.Fprintln(w)
	}
	if len(found) < total {
		fmt.Fprintf(w, "%d of %s; --limit 0 shows all.\n", len(found), plural(total, "change"))
	} else {
		fmt.Fprintf(w, "%s.\n", plural(total, "change"))
	}
	wrap(w, "", "Risk, KEV and rating are as of now. Data built "+stamp(built)+"; times are in UTC.")
}

// factColumns are the CSV columns for what cve.cat's lists say about a
// vulnerability. They mean the same in every command.
var factColumns = []string{"id", "rating", "label", "risk", "epss", "kev_added", "exploited_by", "ransomware", "headline", "url"}

// factRow returns the facts as CSV cells, in the order of factColumns.
func factRow(f *site.Facts) []string {
	risk, epss := "", "" // empty is "not scored", which is not the same as 0
	if f.Risk != nil {
		risk = strconv.Itoa(*f.Risk)
	}
	if f.EPSS != nil {
		epss = strconv.FormatFloat(*f.EPSS, 'f', -1, 64)
	}
	row := []string{f.ID, f.Rating, f.Label, risk, epss, f.KEVAdded, strings.Join(f.ExploitedBy, ";"),
		strconv.FormatBool(f.Ransomware), f.Headline, f.URL}
	for i := range row {
		row[i] = cell(row[i])
	}
	return row
}

// shortFacts is the layout of a vulnerability's facts, and of the heading above.
const shortFacts = "%-20s %-14s %6s  %-3s  %s\n"

// writeFactsHeading prints the heading for writeFactsLine to w.
func writeFactsHeading(w io.Writer) {
	fmt.Fprintf(w, shortFacts, "ID", "RISK", "EPSS", "KEV", "RATING")
}

// writeFactsLine prints a vulnerability's facts to w in columns.
func writeFactsLine(w io.Writer, f *site.Facts) {
	risk, epss, kev, rating := "-", "-", "-", "-"
	if f.Risk != nil {
		risk = strings.TrimSpace(strconv.Itoa(*f.Risk) + " " + f.Label)
	} else if f.Label != "" {
		risk = f.Label
	}
	if f.EPSS != nil {
		epss = percent(*f.EPSS)
	}
	if f.KEVAdded != "" {
		kev = "yes"
	}
	if f.Rating != "" {
		rating = f.Rating
	}
	fmt.Fprintf(w, shortFacts, clean(f.ID), clean(risk), epss, kev, clean(rating))
}

// hoursAgo matches a number of hours, such as "24h".
var hoursAgo = regexp.MustCompile(`^(\d{1,5})h$`)

// sinceFlag adds the --since flag to fs. It takes a date as parseDay does, which
// means the start of that day, or a number of hours. The time goes to target.
func sinceFlag(fs *flag.FlagSet, target *time.Time, given *bool, about string, now time.Time) {
	fs.Func("since", about, func(s string) error {
		if m := hoursAgo.FindStringSubmatch(s); m != nil {
			n, _ := strconv.Atoi(m[1]) // cannot fail: only digits, and few
			*target, *given = now.Add(-time.Duration(n)*time.Hour), true
			return nil
		}
		day, ok := parseDay(s, now)
		if !ok {
			return errors.New("must be a date such as 2026-12-31, or a time ago such as 7d or 24h")
		}
		*target, _ = time.Parse(time.DateOnly, day) // cannot fail: parseDay has checked it
		*given = true
		return nil
	})
}

// cursor is the file that remembers which changes a job has seen. It has the
// changes themselves and not just the time of the last one, because cve.cat
// can publish one after others that carry a later time.
type cursor struct {
	Version int                  `json:"cvecat_cursor"` // of this format, and the sign that the file is one
	Updated time.Time            `json:"updated"`
	Seen    map[string]time.Time `json:"seen"` // when each change was, by Change.Key

	path  string
	first bool // there was no file yet
}

// cursorMemory is how long changes are remembered: longer than cve.cat lists
// them, or they would be new again. An old cached list can still have them too.
const cursorMemory = 60 * 24 * time.Hour

// openCursor reads the file at path. That there is none is fine, but anything
// that would keep one from being written should come out now: a job that
// fails after its output has been sent is hard to notice.
func openCursor(path string) (*cursor, error) {
	c := &cursor{Version: 1, path: path}
	if path == "" {
		return nil, errors.New("needs a file name")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if info, err := os.Stat(filepath.Dir(path)); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("there is no folder %s", filepath.Dir(path))
		}
		c.first = true
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	// Never start over with a file that cannot be read, or overwrite one that is
	// something else.
	c.Version = 0
	if err := json.Unmarshal(data, c); err != nil || c.Version != 1 {
		return nil, fmt.Errorf("%s is not a cursor file of this version of cvecat; delete it to start over, or name another", path)
	}
	return c, nil
}

// has reports whether a change was seen in an earlier run.
func (c *cursor) has(change *site.Change) bool {
	_, ok := c.Seen[change.Key()]
	return ok
}

// save writes the file with all of changes added, listed or not, and without
// those too old to come up again.
func (c *cursor) save(changes []*site.Change, now time.Time) error {
	if c.Seen == nil {
		c.Seen = map[string]time.Time{}
	}
	for _, change := range changes {
		c.Seen[change.Key()] = change.At
	}
	for key, at := range c.Seen {
		if now.Sub(at) > cursorMemory {
			delete(c.Seen, key)
		}
	}
	c.Updated = now
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	// Replace the file in one step, so that a crash leaves the old one.
	tmp, err := os.CreateTemp(filepath.Dir(c.path), ".cvecat-*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), c.path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}
