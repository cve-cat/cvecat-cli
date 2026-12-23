// The pulse command: lists cve.cat's Pulse metrics, and shows one as a table,
// CSV or JSON after joining, filtering and sorting it. This file turns flags
// into those steps and prints the result; the steps are in the site package.

package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cve-cat/cvecat-cli/internal/site"
)

// pulseAbout is the text of "cvecat pulse -h" between the usage line and the
// flags.
const pulseAbout = `Show a metric of cve.cat's Pulse, which measures exploitation and severity over
all records: what was newly reported exploited, who reported it first, how long
exploitation takes, which vendors carry the most risk. Without a METRIC, list
them all.

A CONDITION is a column, a comparison and a value, in quotes because of the
shell: "risk_score>=50", "vendor~micro" (contains), "label>=Active",
"cisa_kev!=" (has a value). Comparisons are = != > >= < <= ~ and !~ (contains
not). Given more than once, all must hold.

A DATE is 2026-12-31, or a number of days ago, such as 7d. Days are in UTC.

--join adds the columns of another metric that shares a key, or of signals,
summaries or changes for lists of vulnerabilities. Joined columns are named
after their table, such as signals.epss. The rows stay those of METRIC.

Examples:
  cvecat pulse
  cvecat pulse exploited_30d --from 7d --where "label>=Active"
  cvecat pulse exploited_90d --where vendor~fortinet --format csv > fortinet.csv
  cvecat pulse firehose --join exploited_weekly --output weekly.csv
  cvecat pulse exploited_30d --join signals,summaries --where "signals.epss>=0.5"
  cvecat pulse vendor_risk --about`

// pulse runs the pulse command with the arguments after its name, and returns
// the exit code. No rows left is a valid answer, so that is exitOK too.
func (a *app) pulse(args []string) int {
	var from, to string
	var joins, columns []string
	var conditions []site.Condition
	now := a.now().UTC()
	fs := a.flags("pulse [METRIC] [flags]", pulseAbout)
	out := formatFlag(fs, "text", "json", "csv", "ids")
	fs.Func("where", "only rows that meet this `CONDITION`; can be repeated", func(s string) error {
		c, err := site.ParseCondition(s)
		conditions = append(conditions, c)
		return err
	})
	dateFlag(fs, &from, "from", "only rows of this `DATE` or later", now)
	dateFlag(fs, &to, "to", "only rows of this `DATE` or earlier", now)
	date := fs.String("date", "", "the `column` that --from and --to look at (default first_reported, week, month or quarter)")
	listFlag(fs, &joins, "join", "add the columns of these `tables`: metrics, signals, summaries or changes")
	listFlag(fs, &columns, "columns", "show these `columns`, in this order")
	order := fs.String("sort", "", "sort by this `column`, highest or latest first, or text from A to Z")
	reverse := fs.Bool("reverse", false, "reverse the order of --sort")
	limit := limitFlag(fs)
	about := fs.Bool("about", false, "explain the metric and its columns, without its rows")
	output := fs.String("output", "", "write to this `file`, as CSV or JSON if its name ends so and there is no --format")

	names, code, done := a.parse(fs, args)
	if done {
		return code
	}
	given := map[string]bool{} // the flags on the command line
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	// "report.csv" with a text table in it is never what was meant.
	if !given["format"] {
		switch strings.ToLower(filepath.Ext(*output)) {
		case ".csv":
			out.value = "csv"
		case ".json":
			out.value = "json"
		}
	}
	switch {
	case given["output"] && *output == "":
		return a.usageError("--output needs a file name")
	case len(names) > 1:
		return a.usageError("one metric at a time; --join %s adds the columns of another", names[1])
	case from != "" && to != "" && from > to:
		return a.usageError("--from is after --to")
	case *date != "" && from == "" && to == "":
		return a.usageError("--date only says what --from and --to look at; give one of those too")
	case *reverse && *order == "":
		return a.usageError("--reverse needs --sort")
	case *about && out.value != "text":
		return a.usageError("--about is for reading; JSON output always has the same facts")
	}
	if len(names) == 0 {
		// Name the first flag that needs a metric, so as not to ignore it.
		for _, name := range []string{"where", "from", "to", "join", "columns", "sort", "limit", "about"} {
			if given[name] {
				return a.usageError(`--%s needs a metric; "cvecat pulse" lists them`, name)
			}
		}
		if out.value == "ids" {
			return a.usageError("--format ids needs a metric that lists vulnerabilities")
		}
		return a.deliver(*output, func(w io.Writer) int { return a.pulseList(w, out.value) })
	}

	s := a.connect()
	m, err := s.Metric(metricID(names[0]))
	if err != nil {
		return a.pulseFailed(s, err)
	}
	if *about {
		return a.deliver(*output, func(w io.Writer) int { writeAbout(w, m); return exitOK })
	}
	view := &pulseView{metric: m, built: len(m.Columns), sorted: *order}

	// Join first, so that joined columns can be filtered and sorted by.
	for _, name := range joins {
		name = metricID(name)
		if name == m.ID || slices.ContainsFunc(view.joined, func(j *site.Joined) bool { return j.Table == name }) {
			return a.usageError("%s is in there already", name)
		}
		joined, err := s.Join(m, name)
		if err != nil {
			return a.pulseFailed(s, err)
		}
		// All the new columns being empty looks like a fact about the rows.
		if joined.Matched == 0 && len(m.Rows) > 0 {
			a.log("warning: no row of %s has the same %s as one of %s", m.ID, joined.Key, name)
		}
		view.joined = append(view.joined, joined)
	}

	total := len(m.Rows)
	if from != "" || to != "" {
		key := *date
		if key == "" {
			key = m.DateColumn()
		}
		switch {
		case key == "":
			return a.usageError("%s has no column to filter by date", m.ID)
		case !m.Has(key):
			return a.usageError("%v", m.NoColumn(key))
		case m.Kind(key) != site.KindDate && m.Kind(key) != site.KindEmpty:
			return a.usageError("%s does not hold dates", key)
		}
		// Only for the metric's own date: other dates reach back further, and
		// their earliest says nothing about what the metric covers.
		if key == m.DateColumn() {
			if first := m.Before(key, from); first != "" {
				a.log("warning: %s has nothing before %s%s", m.ID, first, longerWindow(m.ID))
			}
		}
		m.Between(key, from, to)
		view.used = append(view.used, key)
	}
	for _, c := range conditions {
		// "7d" is only a date in a column of dates.
		if m.Has(c.Key) && m.Kind(c.Key) == site.KindDate {
			if day, ok := parseDay(c.Value, now); ok {
				c.Value = day
			}
		}
		if err := m.Where(c); err != nil {
			return a.usageError("--where: %v", err)
		}
		view.used = append(view.used, c.Key)
	}
	if *order != "" {
		if err := m.Sort(*order, *reverse); err != nil {
			return a.usageError("--sort: %v", err)
		}
	}
	for _, key := range columns {
		if !m.Has(key) {
			return a.usageError("--columns: %v", m.NoColumn(key))
		}
	}
	if out.value == "ids" && !m.Has("cve") {
		return a.usageError("%s does not list vulnerabilities, so it has no IDs", m.ID)
	}
	view.total, view.matched = total, len(m.Rows)
	// Tables by week, month or quarter are short, and run from old to new: the
	// usual limit would cut off just the latest.
	if key := m.DateColumn(); *limit == -1 && key != "" && key != "first_reported" {
		*limit = 0
	}
	m.Rows = limited(m.Rows, *limit, out.value)
	view.columns = columns
	return a.deliver(*output, func(w io.Writer) int { return a.pulseTable(w, view, out.value) })
}

// pulseView is a metric that is ready to print, and how it came about.
type pulseView struct {
	metric  *site.Metric
	built   int            // how many of the first columns are the metric's own, not joined
	joined  []*site.Joined // what was joined to it
	columns []string       // the columns the user asked for; none for the default
	used    []string       // the columns filtered by
	sorted  string         // the column sorted by, or ""
	total   int            // rows before filters
	matched int            // rows after filters, before the limit
}

// deliver runs a function that prints a command's result, and returns its exit
// code. The result goes to stdout or, if path is not "", to that file. The file
// is only written once the result is complete, so a failure never costs the
// user the one from yesterday. Note: PowerShell's own ">" can change the
// encoding, which is why there is a flag for this.
func (a *app) deliver(path string, write func(io.Writer) int) int {
	if path == "" {
		return write(a.stdout)
	}
	var result bytes.Buffer
	if code := write(&result); code != exitOK {
		return code
	}
	if err := os.WriteFile(path, result.Bytes(), 0o666); err != nil {
		a.log("could not write the output: %v", err)
		return exitFailure
	}
	return exitOK
}

// pulseFailed reports an error from reading or joining metrics, and returns the
// exit code. For a metric that does not exist, it lists those that do.
func (a *app) pulseFailed(s *site.Site, err error) int {
	if errors.Is(err, site.ErrNoMetric) {
		var ids []string
		metrics, _, listErr := s.Metrics() // from the cache: Metric has just read it
		if listErr != nil {
			return a.failed(listErr)
		}
		for _, m := range metrics {
			ids = append(ids, m.ID)
		}
		return a.usageError("%v; there are: %s", err, strings.Join(ids, ", "))
	}
	if code := exitCode(err); code != exitFailure {
		return a.failed(err)
	}
	return a.usageError("%v", err) // two tables that do not fit together
}

// metricID returns a metric's ID as cve.cat writes it, given one in any case and
// with dashes.
func metricID(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_")
}

// longerWindow returns a hint at the metric to use when one of the lists by
// number of days is too short, and "" for other metrics.
func longerWindow(id string) string {
	switch id {
	case "exploited_30d", "exploited_90d":
		return "; exploited_180d goes back furthest"
	}
	return ""
}

// listFlag adds a flag to fs that takes words separated by commas, and can be
// repeated. It appends them to target.
func listFlag(fs *flag.FlagSet, target *[]string, name, about string) {
	fs.Func(name, about+", separated by commas", func(s string) error {
		for word := range strings.SplitSeq(s, ",") {
			if word = strings.TrimSpace(word); word == "" {
				return errors.New("has an empty name in it")
			}
			*target = append(*target, word)
		}
		return nil
	})
}

// pulseList prints the metrics there are to w, and returns the exit code.
func (a *app) pulseList(w io.Writer, format string) int {
	metrics, built, err := a.connect().Metrics()
	if err != nil {
		return a.failed(err)
	}
	switch format {
	case "json":
		writeJSON(w, struct {
			Built   time.Time         `json:"generated_at"`
			Metrics []site.MetricInfo `json:"metrics"`
		}{built, metrics})
	case "csv":
		c := csv.NewWriter(w)
		c.Write([]string{"id", "title", "summary"})
		for _, m := range metrics {
			c.Write([]string{cell(m.ID), cell(m.Title), cell(m.Summary)})
		}
		c.Flush()
	default:
		for _, m := range metrics {
			fmt.Fprintln(w, clean(m.ID))
			wrap(w, "    ", m.Title)
		}
		fmt.Fprintf(w, "\n%s, computed %s.\n", plural(len(metrics), "metric"), stamp(built))
		fmt.Fprintln(w, `"cvecat pulse METRIC" shows one; add --about for how it is measured.`)
	}
	return exitOK
}

// writeAbout prints to w what a metric says, how it is measured and which
// columns it has.
func writeAbout(w io.Writer, m *site.Metric) {
	wrap(w, "", m.Title)
	fmt.Fprintln(w)
	wrap(w, "", m.Summary)
	fmt.Fprintln(w, "\nMethod")
	paragraphs(w, m.Method)
	if len(m.Notes) > 0 {
		fmt.Fprintln(w, "\nNotes")
		for _, note := range m.Notes {
			wrap(w, "  - ", note)
		}
	}
	fmt.Fprintln(w, "\nColumns")
	longest := 0
	for _, c := range m.Columns {
		longest = max(longest, utf8.RuneCountInString(clean(c.Key)))
	}
	for _, c := range m.Columns {
		wrap(w, "  "+pad(clean(c.Key), longest, false)+"  ", c.Label+" ("+string(m.Kind(c.Key))+")")
	}
	fmt.Fprintln(w)
	if keys := m.JoinKeys(); len(keys) > 0 {
		wrap(w, "", "Can be joined by: "+strings.Join(keys, ", ")+".")
	}
	fmt.Fprintf(w, "%s, computed %s.\n", plural(len(m.Rows), "row"), stamp(m.Built))
}

// pulseTable prints a metric's rows to w, and returns the exit code.
func (a *app) pulseTable(w io.Writer, v *pulseView, format string) int {
	m := v.metric
	keys := v.columns
	if len(keys) == 0 {
		keys = m.Keys()
	}
	switch format {
	case "json":
		// Each row has the chosen columns only, and null for what it lacks.
		rows := make([]site.Row, len(m.Rows))
		for i, row := range m.Rows {
			rows[i] = site.Row{}
			for _, key := range keys {
				rows[i][key] = row[key]
			}
		}
		var columns []site.Column // in the order of the output, which rows cannot show
		for _, key := range keys {
			columns = append(columns, m.Columns[slices.Index(m.Keys(), key)])
		}
		joined := v.joined
		if joined == nil {
			joined = []*site.Joined{} // so that JSON has [] and not null
		}
		about := *m
		about.Columns = columns
		writeJSON(w, struct {
			site.Metric
			Joined  []*site.Joined `json:"joined"`
			Total   int            `json:"rows_total"`
			Matched int            `json:"rows_matched"`
			Rows    []site.Row     `json:"rows"`
		}{about, joined, v.total, v.matched, rows})
	case "csv":
		c := csv.NewWriter(w)
		c.Write(keys)
		for _, row := range m.Rows {
			record := make([]string, len(keys))
			for i, key := range keys {
				record[i] = site.Text(row[key])
				// Only text can be a formula. A number may well start with "-",
				// and has to stay a number.
				if _, ok := row[key].(string); ok {
					record[i] = cell(record[i])
				}
			}
			c.Write(record)
		}
		c.Flush()
	case "ids":
		for _, row := range m.Rows {
			if id := site.Text(row["cve"]); id != "" {
				fmt.Fprintln(w, clean(id))
			}
		}
	default:
		writeRows(w, v)
	}
	return exitOK
}

// writeRows prints a metric to w as text: what it says, a table with as many
// columns as fit, and what the table left out.
func writeRows(w io.Writer, v *pulseView) {
	m := v.metric
	wrap(w, "", m.Title)
	wrap(w, "", m.Summary)
	fmt.Fprintln(w)
	cols, hidden := v.fit()
	if len(m.Rows) > 0 {
		writeColumns(w, cols)
		fmt.Fprintln(w)
	}
	switch {
	case v.matched == 0:
		fmt.Fprintf(w, "None of %s.\n", plural(v.total, "row"))
	case len(m.Rows) < v.matched:
		fmt.Fprintf(w, "%d of %s; --limit 0 shows all.\n", len(m.Rows), plural(v.matched, "row"))
	default:
		fmt.Fprintf(w, "%s.\n", plural(v.matched, "row"))
	}
	if v.matched > 0 && v.matched < v.total {
		// The summary above the table is about all rows.
		fmt.Fprintf(w, "Filtered from %d; the text at the top is about all of them.\n", v.total)
	}
	for _, j := range v.joined {
		wrap(w, "", fmt.Sprintf("Joined %s by %s: it had something for %d of %s.", j.Table, j.Key, j.Matched, plural(v.total, "row")))
	}
	if len(hidden) > 0 && len(m.Rows) > 0 {
		wrap(w, "", "More columns, with --columns or --format csv: "+strings.Join(hidden, ", ")+".")
	}
	wrap(w, "", fmt.Sprintf(`Computed %s. "cvecat pulse %s --about" says how.`, stamp(m.Built), clean(m.ID)))
}

// column is a column of a text table, ready to print.
type column struct {
	key   string
	cells []string // one per row
	right bool     // aligned to the right, as numbers are
	width int      // of the longest cell or the name, in characters
}

// maxCell is how much of a cell a text table shows. More would leave no room
// for other columns; CSV has all of it.
const maxCell = 36

// minCell is the least a cell is cut down to, about the length of a vendor and
// the start of a product. Less says nothing.
const minCell = 16

// firstColumns are shown before others in lists of vulnerabilities, which have
// far more columns than fit: when, how bad, and what.
var firstColumns = []string{"first_reported", "risk_score", "label", "affected", "rating"}

// fit returns the columns to show as text, and the names of those that did not
// fit. Columns the user asked for are all shown, however wide.
func (v *pulseView) fit() (cols []*column, hidden []string) {
	m := v.metric
	if len(v.columns) > 0 {
		for _, key := range v.columns {
			cols = append(cols, v.column(key))
		}
		return cols, nil
	}
	// Order the columns by how much they matter to this question: what the row
	// is, what the user sorted and filtered by, what was joined, all others.
	var order []string
	add := func(keys ...string) {
		for _, key := range keys {
			if m.Has(key) && !slices.Contains(order, key) {
				order = append(order, key)
			}
		}
	}
	keys := m.Keys()
	if m.Has("cve") {
		add("cve")
		add(v.sorted)
		add(v.used...)
		if len(v.joined) == 0 {
			add(firstColumns...)
		}
	} else {
		// The first column names the row, but for a rank in front.
		add(keys[:min(2, v.built)]...)
		add(v.sorted)
		add(v.used...)
	}
	add(keys[v.built:]...)
	add(keys...)

	// Take what fits. A narrow column may still fit after one that did not, and
	// text can be cut to the room there is, if that leaves enough to read.
	room := width
	for _, key := range order {
		c := v.column(key)
		if c.width > room && !c.right && room >= max(minCell, utf8.RuneCountInString(c.key)) {
			c.clip(room)
		}
		if c.width > room && len(cols) > 0 {
			hidden = append(hidden, key)
			continue
		}
		cols = append(cols, c)
		room -= c.width + 2 // two spaces between columns
	}
	return cols, hidden
}

// column returns a column of the rows, ready to print.
func (v *pulseView) column(key string) *column {
	c := &column{key: clean(key), right: v.metric.Kind(key) == site.KindNumber}
	for _, row := range v.metric.Rows {
		text := clean(site.Text(row[key]))
		switch value := row[key].(type) {
		case nil:
			text = "-"
		case bool:
			text = "no"
			if value {
				text = "yes"
			}
		}
		c.cells = append(c.cells, text)
	}
	c.clip(maxCell)
	return c
}

// clip shortens cells to at most n characters, and sets the column's width to
// match. The name is never cut, as it is what the user has to type.
func (c *column) clip(n int) {
	c.width = utf8.RuneCountInString(c.key)
	for i, text := range c.cells {
		if r := []rune(text); len(r) > n {
			c.cells[i] = strings.TrimRight(string(r[:n-3]), " ") + "..."
		}
		c.width = max(c.width, utf8.RuneCountInString(c.cells[i]))
	}
}

// writeColumns prints a table to w. The headings are the names that --where,
// --sort and --columns take, not those of the website.
func writeColumns(w io.Writer, cols []*column) {
	// Prints one line, given what each column has in it.
	line := func(text func(*column) string) {
		var parts []string
		for _, c := range cols {
			parts = append(parts, pad(text(c), c.width, c.right))
		}
		fmt.Fprintln(w, strings.TrimRight(strings.Join(parts, "  "), " "))
	}
	line(func(c *column) string { return strings.ToUpper(c.key) })
	for i := range cols[0].cells {
		line(func(c *column) string { return c.cells[i] })
	}
}

// pad returns s filled up with spaces to n characters, in front if right is
// set. fmt can do this too, but not with a width that includes accents.
func pad(s string, n int, right bool) string {
	fill := strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
	if right {
		return fill + s
	}
	return s + fill
}

// writeJSON prints a value to w as indented JSON.
func writeJSON(w io.Writer, value any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // Go escapes <, > and & for web pages, which makes text hard to read
	enc.SetIndent("", "  ")
	enc.Encode(value)
}
