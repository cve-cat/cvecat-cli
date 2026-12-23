// Pulse, cve.cat's measurements over all its records: reading a metric, joining
// it with other data, filtering and sorting its rows. The metrics are listed in
// https://cve.cat/pulse/v1/index.json. They are tables with columns of their
// own, and cve.cat adds and changes metrics, so nothing here depends on a
// particular one.

package site

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// MetricInfo is a metric as the index lists it.
type MetricInfo struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"` // the current numbers in a sentence or two
	Path    string `json:"json"`    // where the metric's file is, from the site's root
}

// Metric is a table of measurements, with what it says and how it was made.
type Metric struct {
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	Summary string    `json:"summary"`
	Method  string    `json:"method"`
	Notes   []string  `json:"notes"`
	Built   time.Time `json:"generated_at"`
	Columns []Column  `json:"columns"`
	Rows    []Row     `json:"-"` // decoded apart, to keep numbers as they are written
}

// Column is a column of a metric.
type Column struct {
	Key   string `json:"key"`   // its name in rows
	Label string `json:"label"` // its heading on the website
}

// Row is a row of a metric, by column key. A value is a string, a json.Number
// (which keeps "7.0" as it was written), a bool, or nil if there is none.
type Row map[string]any

// Joined says how joining a table went.
type Joined struct {
	Table   string `json:"table"`
	Key     string `json:"key"`     // the column both have
	Matched int    `json:"matched"` // rows of the metric that the table had something for
}

// ErrNoMetric means that Pulse has no metric of that name.
var ErrNoMetric = errors.New("no such metric")

// JoinTables are the tables that are not metrics and that Join also takes. They
// have one row per vulnerability.
var JoinTables = []string{"signals", "summaries", "changes"}

// joinKeys are the columns that mean the same in every metric that has them.
// Others share a name only: "label" is a risk label in one metric and the name
// of a source in another. The first one that fits is used.
var joinKeys = []string{"cve", "week", "month", "quarter", "vendor", "cna", "source", "delay"}

// Metrics returns the metrics there are, in the website's order.
func (s *Site) Metrics() ([]MetricInfo, time.Time, error) {
	var doc struct {
		Built   time.Time    `json:"generated_at"`
		Metrics []MetricInfo `json:"metrics"`
	}
	err := s.get("pulse/v1/index.json", &doc)
	return doc.Metrics, doc.Built, err
}

// Metric returns the metric with the given ID. The error is ErrNoMetric if the
// index does not list it. The file is never guessed at, since many requests for
// files that do not exist get an address blocked.
func (s *Site) Metric(id string) (*Metric, error) {
	metrics, _, err := s.Metrics()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(metrics, func(m MetricInfo) bool { return m.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoMetric, id)
	}
	// The path becomes part of a URL, so only take one of the expected shape.
	path := strings.TrimPrefix(metrics[i].Path, "/")
	if !metricPath.MatchString(path) {
		return nil, &fetch.Unavailable{URL: s.Fetch.BaseURL + "/pulse/v1/index.json",
			Reason: "it gives an unexpected path for " + id}
	}
	var doc struct {
		Metric
		Rows []json.RawMessage `json:"rows"`
	}
	if err := s.get(path, &doc); err != nil {
		return nil, err
	}
	m := &doc.Metric
	for _, raw := range doc.Rows {
		row, err := decodeRow(raw)
		if err != nil {
			return nil, &fetch.Unavailable{URL: s.Fetch.BaseURL + "/" + path, Reason: "a row is not in the expected format"}
		}
		// Page addresses are relative to the site, which is of no use here.
		if link, ok := row["url"].(string); ok && strings.HasPrefix(link, "/") {
			row["url"] = s.Fetch.BaseURL + link
		}
		m.Rows = append(m.Rows, row)
	}
	m.addUnlisted()
	return m, nil
}

// metricPath matches the path of a metric's file.
var metricPath = regexp.MustCompile(`^pulse/v1/[A-Za-z0-9_-]+\.json$`)

// decodeRow reads one row of a metric.
func decodeRow(raw []byte) (Row, error) {
	var row Row
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&row); err != nil {
		return nil, err
	}
	// No metric has lists or objects in its cells so far. Should one get them,
	// their JSON is still something to show.
	for key, value := range row {
		switch value.(type) {
		case []any, map[string]any:
			text, _ := json.Marshal(value) // cannot fail: it was JSON just now
			row[key] = string(text)
		}
	}
	return row, nil
}

// addUnlisted adds the columns that rows have but the metric does not list,
// such as "source" behind the "label" of some, which is what they join by.
func (m *Metric) addUnlisted() {
	var extra []string
	for _, row := range m.Rows {
		for key := range row {
			if !m.Has(key) && !slices.Contains(extra, key) {
				extra = append(extra, key)
			}
		}
	}
	slices.Sort(extra) // a row is a map, which has no order
	for _, key := range extra {
		m.Columns = append(m.Columns, Column{Key: key, Label: key})
	}
}

// Has reports whether the metric has a column.
func (m *Metric) Has(key string) bool {
	return slices.ContainsFunc(m.Columns, func(c Column) bool { return c.Key == key })
}

// Keys returns the names of the columns.
func (m *Metric) Keys() []string {
	keys := make([]string, len(m.Columns))
	for i, c := range m.Columns {
		keys[i] = c.Key
	}
	return keys
}

// JoinKeys returns the columns that the metric can be joined by.
func (m *Metric) JoinKeys() []string {
	var keys []string
	for _, key := range joinKeys {
		if m.Has(key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// Join adds the columns of another table to the metric: another metric, or one
// of JoinTables. Their names get the table's in front, as in "signals.epss", so
// that they never clash and never change. The metric keeps exactly its own
// rows. An error other than ErrNoMetric or an outage says why the two do not
// fit together.
func (s *Site) Join(m *Metric, name string) (*Joined, error) {
	var other *Metric
	var err error
	switch name {
	case "signals", "summaries", "changes":
		// Check this first: there is no use in downloading anything otherwise.
		if !m.Has("cve") {
			return nil, fmt.Errorf("%s has one row per vulnerability, and %s does not list any", name, m.ID)
		}
		other, err = s.joinTable(name)
	default:
		other, err = s.Metric(name)
	}
	if err != nil {
		return nil, err
	}

	// Look for a column that both have, and that names each row of the other
	// table once. Without the latter, rows would have to be repeated, and any
	// sum over the result would be wrong.
	repeats := ""
	for _, key := range m.JoinKeys() {
		if !other.Has(key) {
			continue
		}
		rows := map[string]Row{}
		unique := true
		for _, row := range other.Rows {
			if value := Text(row[key]); value != "" {
				unique = unique && rows[value] == nil
				rows[value] = row
			}
		}
		if !unique {
			repeats = key
			continue
		}
		return m.join(other, key, rows), nil
	}
	if repeats != "" {
		return nil, fmt.Errorf("%s has several rows per %s; try it the other way round: %s, joined with %s",
			name, repeats, name, m.ID)
	}
	by := "nothing"
	if keys := other.JoinKeys(); len(keys) > 0 {
		by = strings.Join(keys, " or ")
	}
	return nil, fmt.Errorf("%s and %s have no column in common to join by; %s can be joined by %s", m.ID, name, name, by)
}

// join adds the columns of other to the metric. rows are other's rows by their
// value in the column key.
func (m *Metric) join(other *Metric, key string, rows map[string]Row) *Joined {
	result := &Joined{Table: other.ID, Key: key}
	for _, row := range m.Rows {
		match := rows[Text(row[key])] // nil if there is none, which reads as a row without values
		if match != nil {
			result.Matched++
		}
		for _, c := range other.Columns {
			if c.Key != key {
				row[other.ID+"."+c.Key] = match[c.Key]
			}
		}
	}
	for _, c := range other.Columns {
		if c.Key != key {
			m.Columns = append(m.Columns, Column{Key: other.ID + "." + c.Key, Label: c.Label + " (" + other.ID + ")"})
		}
	}
	return result
}

// joinTable returns one of JoinTables in the form of a metric with the column
// "cve".
func (s *Site) joinTable(name string) (*Metric, error) {
	m := &Metric{ID: name}
	// Takes the columns in turn, as key and heading.
	columns := func(pairs ...string) {
		m.Columns = []Column{{"cve", "CVE"}}
		for i := 0; i < len(pairs); i += 2 {
			m.Columns = append(m.Columns, Column{pairs[i], pairs[i+1]})
		}
	}
	switch name {
	case "signals":
		var doc struct {
			Rows []signal `json:"signals"`
		}
		if err := s.get("v1/signals.json", &doc); err != nil {
			return nil, err
		}
		columns("risk", "Risk", "label", "Risk label", "epss", "EPSS", "rating", "Rating", "kev_added", "CISA KEV",
			"exploited_by", "Exploited per", "ransomware", "Ransomware")
		for _, r := range doc.Rows {
			row := Row{"cve": r.ID, "risk": nil, "label": text(r.Label), "epss": number(r.EPSS), "rating": text(r.Rating),
				"kev_added": text(r.KEVAdded), "exploited_by": text(strings.Join(r.ExploitedBy, ";")), "ransomware": r.Ransomware}
			if r.Risk != nil {
				row["risk"] = json.Number(strconv.Itoa(*r.Risk))
			}
			m.Rows = append(m.Rows, row)
		}
	case "summaries":
		var doc struct {
			Rows []struct {
				ID       string   `json:"id"`
				Headline string   `json:"headline"`
				CVSS     *float64 `json:"cvss"`
				Reviewed string   `json:"reviewed_at"`
				Products []string `json:"products"`
			} `json:"summaries"`
		}
		if err := s.get("v1/index.json", &doc); err != nil {
			return nil, err
		}
		columns("headline", "Headline", "cvss", "CVSS", "reviewed", "Reviewed", "products", "Products")
		for _, r := range doc.Rows {
			m.Rows = append(m.Rows, Row{"cve": r.ID, "headline": text(r.Headline), "cvss": number(r.CVSS),
				"reviewed": text(dayOf(r.Reviewed)), "products": text(strings.Join(r.Products, ";"))})
		}
	case "changes":
		var doc struct {
			Rows []struct {
				ID   string `json:"id"`
				Kind string `json:"kind"`
				At   string `json:"at"` // all in UTC and one format, so they compare as text
			} `json:"changes"`
		}
		if err := s.get("v1/changes.json", &doc); err != nil {
			return nil, err
		}
		columns("count", "Changes", "kinds", "Kinds of change", "latest", "Latest change")
		// One vulnerability can have changed several times. Bring that down to
		// one row each.
		type total struct {
			count  int
			kinds  []string
			latest string
		}
		totals := map[string]*total{}
		for _, r := range doc.Rows {
			t := totals[r.ID]
			if t == nil {
				t = new(total)
				totals[r.ID] = t
			}
			t.count++
			t.latest = max(t.latest, r.At)
			if !slices.Contains(t.kinds, r.Kind) {
				t.kinds = append(t.kinds, r.Kind)
			}
		}
		for id, t := range totals {
			slices.Sort(t.kinds)
			m.Rows = append(m.Rows, Row{"cve": id, "count": json.Number(strconv.Itoa(t.count)),
				"kinds": text(strings.Join(t.kinds, ";")), "latest": text(dayOf(t.latest))})
		}
	}
	return m, nil
}

// text returns a string as a row's value: nil if it is empty.
func text(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// number returns a number as a row's value: nil if there is none.
func number(f *float64) any {
	if f == nil {
		return nil
	}
	return json.Number(strconv.FormatFloat(*f, 'f', -1, 64))
}

// Text returns a row's value as text, "" if there is none.
func Text(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

// Kind is what a column holds, which decides how its values compare.
type Kind string

// The kinds of column. Empty columns are apart, as any comparison with them is
// fine and finds nothing: a source can have listed nothing this month.
const (
	KindEmpty  Kind = "empty"
	KindNumber Kind = "number"
	KindBool   Kind = "true or false"
	KindDate   Kind = "date"
	KindText   Kind = "text"
)

// Kind returns what a column holds, going by its values, as the files do not
// say. A column with more than one kind counts as text.
func (m *Metric) Kind(key string) Kind {
	kind := KindEmpty
	for _, row := range m.Rows {
		var k Kind
		switch v := row[key].(type) {
		case nil:
			continue
		case json.Number:
			k = KindNumber
		case bool:
			k = KindBool
		case string:
			k = KindText
			if dayOf(v) != "" {
				k = KindDate
			}
		}
		if kind != KindEmpty && kind != k {
			return KindText
		}
		kind = k
	}
	return kind
}

// The forms in which metrics give a time: a day (maybe with the time of day), a
// month, a quarter.
var (
	dayForm     = regexp.MustCompile(`^\d{4}-\d\d-\d\d(T[\d:.]+Z)?$`)
	monthForm   = regexp.MustCompile(`^\d{4}-\d\d$`)
	quarterForm = regexp.MustCompile(`^(\d{4}) Q([1-4])$`)
)

// dayOf returns the day a value names, or the first day of the month or quarter
// it names, as 2006-01-02. It returns "" for anything else.
func dayOf(s string) string {
	if dayForm.MatchString(s) {
		return s[:10]
	}
	if monthForm.MatchString(s) {
		return s + "-01"
	}
	if q := quarterForm.FindStringSubmatch(s); q != nil {
		return q[1] + "-" + [...]string{"01", "04", "07", "10"}[q[2][0]-'1'] + "-01"
	}
	return ""
}

// dateColumns are the columns that say when a row is of, for a filter by date
// that names no column. In a metric with several dates, these are what it is
// about.
var dateColumns = []string{"first_reported", "week", "month", "quarter"}

// DateColumn returns the column that says when a row is of, or "" if none does.
func (m *Metric) DateColumn() string {
	for _, key := range dateColumns {
		if m.Has(key) {
			return key
		}
	}
	return ""
}

// Between keeps the rows whose date in a column is from one day to another,
// inclusive. Either can be "". A week, month or quarter counts as its first
// day.
func (m *Metric) Between(key, from, to string) {
	m.keep(func(row Row) bool {
		day := dayOf(Text(row[key]))
		return day != "" && (from == "" || day >= from) && (to == "" || day <= to)
	})
}

// period returns how many days a row covers, for a column of dates.
func period(key string) int {
	switch key {
	case "week":
		return 7
	case "month":
		return 31
	case "quarter":
		return 92
	}
	return 1
}

// Before returns the first day the metric covers if that is later than from,
// and otherwise "": a list of the last 30 days has no answer for the last 60.
// key must be the column DateColumn returned, as other dates go back further.
func (m *Metric) Before(key, from string) string {
	first := ""
	for _, row := range m.Rows {
		if day := dayOf(Text(row[key])); day != "" && (first == "" || day < first) {
			first = day
		}
	}
	start, err1 := time.Parse(time.DateOnly, first)
	asked, err2 := time.Parse(time.DateOnly, from)
	// Up to one period is no gap: "30d" on a list of 30 days, which counts
	// today, asks for one day more than there is.
	if err1 != nil || err2 != nil || start.Sub(asked) <= time.Duration(period(key))*24*time.Hour {
		return ""
	}
	return first
}

// keep removes the rows that a function does not return true for.
func (m *Metric) keep(ok func(Row) bool) {
	m.Rows = slices.DeleteFunc(m.Rows, func(row Row) bool { return !ok(row) })
}

// Condition is a filter on one column, such as "risk_score>=50".
type Condition struct {
	Key   string
	Op    string // one of = != > >= < <= ~ (contains) !~
	Value string // "" for "no value", with = and !=
}

// conditionForm matches a condition. The longer operators come first, or ">="
// would be read as ">" and a value of "=...".
var conditionForm = regexp.MustCompile(`^\s*([\w.-]+?)\s*(!=|>=|<=|!~|=|>|<|~)\s*(.*?)\s*$`)

// ParseCondition reads a condition, and returns an error that says what it
// should look like.
func ParseCondition(s string) (Condition, error) {
	c := conditionForm.FindStringSubmatch(s)
	if c == nil {
		// An unquoted > never gets here: the shell takes it for a redirect.
		return Condition{}, errors.New(`must be a column, a comparison (= != > >= < <= ~ !~) and a value, in quotes: "risk_score>=50"`)
	}
	return Condition{Key: c[1], Op: c[2], Value: c[3]}, nil
}

// scaleOf returns the scale that a word is on, lowest first, and nil if it is
// on none: risk labels and ratings have an order that is not the alphabet's.
func scaleOf(word string) []string {
	for _, scale := range [][]string{Labels, Levels} {
		if rank(scale, word) >= 0 && word != "" {
			return scale
		}
	}
	return nil
}

// rank returns the place of a word on a scale, in any case, or -1.
func rank(scale []string, word string) int {
	return slices.IndexFunc(scale, func(s string) bool { return strings.EqualFold(s, word) })
}

// Where keeps the rows that meet a condition. It returns an error, and changes
// nothing, if the condition makes no sense for the column.
func (m *Metric) Where(c Condition) error {
	if !m.Has(c.Key) {
		return m.NoColumn(c.Key)
	}
	kind := m.Kind(c.Key)
	ordering := strings.ContainsAny(c.Op, "<>")
	// compare returns how a value that is not nil relates to the condition's,
	// as cmp.Compare does. ok is false if the two cannot be compared.
	var compare func(value any) (order int, ok bool)
	switch {
	case strings.HasSuffix(c.Op, "~"):
		// Contains, in any case, whatever the column holds.
		want := strings.ToLower(c.Value)
		m.keep(func(row Row) bool {
			return strings.Contains(strings.ToLower(Text(row[c.Key])), want) == (c.Op == "~")
		})
		return nil
	case c.Value == "" && ordering:
		return fmt.Errorf("%s%s needs a value", c.Key, c.Op)
	case c.Value == "", kind == KindEmpty:
		// Only "no value" equals no value, and nil never gets to compare.
		compare = func(any) (int, bool) { return 1, false }
	case kind == KindNumber:
		want, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			return fmt.Errorf("%s holds numbers, and %q is none", c.Key, c.Value)
		}
		compare = func(value any) (int, bool) {
			n, err := value.(json.Number).Float64()
			return cmp.Compare(n, want), err == nil
		}
	case kind == KindBool:
		want, err := strconv.ParseBool(strings.ToLower(c.Value))
		if err != nil || ordering {
			return fmt.Errorf("%s is true or false, so compare it as %s=true", c.Key, c.Key)
		}
		compare = func(value any) (int, bool) {
			if value.(bool) == want {
				return 0, true
			}
			return 1, true
		}
	case kind == KindDate:
		want := dayOf(c.Value)
		if want == "" {
			return fmt.Errorf("%s holds dates, and %q is none; write 2026-12-31, or 7d for 7 days ago", c.Key, c.Value)
		}
		compare = func(value any) (int, bool) { return cmp.Compare(dayOf(Text(value)), want), true }
	case ordering:
		scale := scaleOf(c.Value)
		if scale == nil {
			return fmt.Errorf("%s holds text, which has no order; use =, != or ~", c.Key)
		}
		want := rank(scale, c.Value)
		compare = func(value any) (int, bool) {
			have := rank(scale, Text(value))
			return cmp.Compare(have, want), have >= 0
		}
	default:
		compare = func(value any) (int, bool) {
			if strings.EqualFold(Text(value), c.Value) {
				return 0, true
			}
			return 1, true
		}
	}
	m.keep(func(row Row) bool {
		value := row[c.Key]
		if value == nil {
			// Nothing is known, so it is neither above nor below anything.
			return c.Op == "=" && c.Value == "" || c.Op == "!=" && c.Value != ""
		}
		order, ok := compare(value)
		switch c.Op {
		case "=":
			return ok && order == 0
		case "!=":
			return !ok || order != 0
		case ">":
			return ok && order > 0
		case ">=":
			return ok && order >= 0
		case "<":
			return ok && order < 0
		default: // "<="
			return ok && order <= 0
		}
	})
	return nil
}

// Sort orders the rows by a column: the highest or latest first, text from A to
// Z, and rows without a value last. Equal rows stay in the metric's own order.
// reverse turns the order around, but leaves rows without a value last.
func (m *Metric) Sort(key string, reverse bool) error {
	if !m.Has(key) {
		return m.NoColumn(key)
	}
	// Labels and ratings sort by urgency if every value is on the scale.
	var scale []string
	kind := m.Kind(key)
	if kind == KindText {
		for _, row := range m.Rows {
			if value := Text(row[key]); value != "" {
				if scale == nil {
					scale = scaleOf(value)
				}
				if rank(scale, value) < 0 {
					scale = nil
					break
				}
			}
		}
	}
	slices.SortStableFunc(m.Rows, func(a, b Row) int {
		x, y := a[key], b[key]
		if x == nil || y == nil {
			switch {
			case x != nil:
				return -1
			case y != nil:
				return 1
			}
			return 0
		}
		order := 0
		switch {
		case kind == KindNumber:
			// An error leaves 0, for a number too large to be a measurement.
			n, _ := x.(json.Number).Float64()
			o, _ := y.(json.Number).Float64()
			order = cmp.Compare(o, n)
		case scale != nil:
			order = cmp.Compare(rank(scale, Text(y)), rank(scale, Text(x)))
		case kind == KindText:
			order = cmp.Compare(strings.ToLower(Text(x)), strings.ToLower(Text(y)))
		default: // dates in a form that sorts as text, and true before false
			order = cmp.Compare(Text(y), Text(x))
		}
		if reverse {
			return -order
		}
		return order
	})
	return nil
}

// Values returns the different values a column of text has, in the metric's order,
// or nil if there are more than most.
func (m *Metric) Values(key string, most int) []string {
	var values []string
	for _, row := range m.Rows {
		if value := Text(row[key]); value != "" && !slices.Contains(values, value) {
			if len(values) == most {
				return nil
			}
			values = append(values, value)
		}
	}
	return values
}

// NoColumn returns the error for a column that the metric does not have, which
// lists those it has.
func (m *Metric) NoColumn(key string) error {
	return fmt.Errorf("there is no column %q; the columns are: %s", key, strings.Join(m.Keys(), ", "))
}
