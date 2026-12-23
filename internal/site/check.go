// Checking a product and version: which vulnerabilities with a signal affect
// it, how urgent each is, and what was not checked. It joins three of cve.cat's
// files: affected.json (products and versions), signals.json (exploitation and
// ratings, for the same vulnerabilities) and index.json (headlines).

package site

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/affected"
)

// CheckQuery says what to check.
type CheckQuery struct {
	Product affected.Product
	Version string // to compare with the sources' ranges; "" to list all that name the product

	// Filters, as in Query.
	MinLabel string
	KEV      bool
	// RuledOut also lists vulnerabilities that the version is not affected by,
	// as far as the sources say.
	RuledOut bool
}

// Finding is a vulnerability that names the product, and what that means for
// the version. Scripts depend on the names. Those that search has too mean the
// same there.
type Finding struct {
	Facts
	Status    affected.Status `json:"status"`
	FixedIn   string          `json:"fixed_in,omitempty"`
	FixNote   string          `json:"fix_note,omitempty"` // where FixedIn comes from, or why there is none
	MatchedBy string          `json:"matched_by"`         // "purl", "name" or a longer explanation
	Products  []string        `json:"products"`           // as the sources name them
	Versions  []string        `json:"versions"`           // what the sources state about versions
}

// Facts is what cve.cat's lists say about a vulnerability now. Commands that
// report vulnerabilities from elsewhere add it to each.
type Facts struct {
	ID          string   `json:"id"`
	Risk        *int     `json:"risk"`
	Label       string   `json:"label,omitempty"`
	Rating      string   `json:"rating,omitempty"`
	EPSS        *float64 `json:"epss"`
	KEVAdded    string   `json:"kev_added,omitempty"`
	ExploitedBy []string `json:"exploited_by,omitempty"`
	Ransomware  bool     `json:"ransomware"`
	Headline    string   `json:"headline,omitempty"` // only with a reviewed summary
	URL         string   `json:"url"`
}

// CheckScope says what a check looked at, and what it left out of its findings.
type CheckScope struct {
	Records  int       `json:"records"` // vulnerabilities with a signal, which are all that is checked
	Named    int       `json:"records_naming_product"`
	Built    time.Time `json:"generated_at"`
	Vendors  []string  `json:"vendors"` // whose products matched; several can share a name
	Filtered int       `json:"left_out_by_filters"`
	// Because of the version. Kept apart, as the first is not a statement that
	// the version is safe.
	NotListed   int `json:"left_out_not_in_listed_ranges"`
	NotAffected int `json:"left_out_unaffected_per_source"`
	// Similar has other product names to try, which were not checked. A match
	// does not make them useless: Microsoft puts versions into its names, so
	// "Exchange Server" is one product of many.
	Similar []string `json:"similar_products,omitempty"`
}

// Pressing reports whether a vulnerability is exploited now, or on CISA's list:
// what cve.cat's Action and MCP server report by default.
func (f *Facts) Pressing() bool {
	return f.KEVAdded != "" || slices.Index(Labels, f.Label) >= slices.Index(Labels, "Active")
}

// Passes reports whether a vulnerability passes the filters: on CISA's list if kev is
// set, and with at least the label minLabel ("" for any).
func (f *Facts) Passes(kev bool, minLabel string) bool {
	return (!kev || f.KEVAdded != "") && slices.Index(Labels, f.Label) >= slices.Index(Labels, minLabel)
}

// signal is an entry of signals.json.
type signal struct {
	ID          string   `json:"id"`
	Risk        *int     `json:"risk"`
	Label       string   `json:"label"`
	EPSS        *float64 `json:"epss"`
	Rating      string   `json:"rating"`
	KEVAdded    string   `json:"kev_added"`
	ExploitedBy []string `json:"exploited_by"`
	Ransomware  bool     `json:"ransomware"`
}

// Checker answers questions about products. It holds all of the joined files in
// memory, so that thousands of packages can be checked quickly.
type Checker struct {
	Records   int       // vulnerabilities with a signal, which are all that is checked
	Built     time.Time // when cve.cat built the data
	index     *affected.Index
	signals   map[string]*signal // by ID, as is the next
	headlines map[string]string
	aliases   map[string]string           // other IDs in upper case, to the record's own
	records   map[string]*affected.Record // what each vulnerability affects
	baseURL   string
}

// Checker downloads what checks need and returns it ready for use.
func (s *Site) Checker() (*Checker, error) {
	var products struct {
		Built   time.Time         `json:"generated_at"`
		Records []affected.Record `json:"records"`
	}
	if err := s.get("v1/affected.json", &products); err != nil {
		return nil, err
	}
	var signals struct {
		Rows []signal `json:"signals"`
	}
	if err := s.get("v1/signals.json", &signals); err != nil {
		return nil, err
	}
	var summaries list
	if err := s.get("v1/index.json", &summaries); err != nil {
		return nil, err
	}
	c := &Checker{
		Records: len(products.Records), Built: products.Built, index: affected.NewIndex(products.Records),
		signals:   make(map[string]*signal, len(signals.Rows)),
		headlines: make(map[string]string, len(summaries.Summaries)),
		aliases:   map[string]string{},
		records:   make(map[string]*affected.Record, len(products.Records)),
		baseURL:   s.Fetch.BaseURL,
	}
	for i := range signals.Rows {
		c.signals[signals.Rows[i].ID] = &signals.Rows[i]
	}
	for i := range summaries.Summaries {
		s := &summaries.Summaries[i]
		c.headlines[s.ID] = s.Headline
		for _, alias := range s.Aliases {
			c.aliases[strings.ToUpper(alias)] = s.ID
		}
	}
	for i := range products.Records {
		c.records[products.Records[i].ID] = &products.Records[i]
	}
	return c, nil
}

// Facts returns what is known about a vulnerability, given one of its names as
// NormalizeID returns it. known is false if it has no signal, which is not
// the same as harmless; its page may not exist, so there is no URL then.
func (c *Checker) Facts(id string) (f Facts, known bool) {
	if own := c.aliases[strings.ToUpper(id)]; own != "" && c.signals[id] == nil {
		id = own
	}
	f = Facts{ID: id, Headline: c.headlines[id]}
	sig := c.signals[id]
	if sig != nil {
		f.Risk, f.Label, f.EPSS, f.Rating = sig.Risk, sig.Label, sig.EPSS, sig.Rating
		f.KEVAdded, f.ExploitedBy, f.Ransomware = sig.KEVAdded, sig.ExploitedBy, sig.Ransomware
	}
	if known = sig != nil || f.Headline != "" || c.records[id] != nil; known {
		f.URL = c.baseURL + "/" + id + "/"
	}
	return f, known
}

// Affects returns the names of the products a vulnerability affects, as the
// sources spell them. It returns nil if there is nothing in the index.
func (c *Checker) Affects(id string) (products []string) {
	if r := c.records[id]; r != nil {
		for i := range r.Affected {
			if name := r.Affected[i].Name(); r.Affected[i].HasName() && !slices.Contains(products, name) {
				products = append(products, name)
			}
		}
	}
	return products
}

// OfVendor reports whether a vulnerability affects a product of a vendor, given
// the vendor's name or a part of it.
func (c *Checker) OfVendor(id, vendor string) bool {
	r := c.records[id]
	return r != nil && slices.ContainsFunc(r.Affected, func(e affected.Entry) bool { return e.OfVendor(vendor) })
}

// Check returns the vulnerabilities that q asks for, the most urgent first, and
// what was looked at to find them.
func (c *Checker) Check(q CheckQuery) ([]*Finding, *CheckScope) {
	matches := c.index.Find(q.Product)
	scope := &CheckScope{Records: c.Records, Named: len(matches), Built: c.Built, Vendors: []string{}}
	var found []*Finding
	// Judge every match, and count those left out, so that a short list does not
	// look like all there is.
	for _, m := range matches {
		f := c.finding(m, q.Version)
		for _, e := range m.Entries {
			if e.Vendor != "" && !slices.Contains(scope.Vendors, e.Vendor) {
				scope.Vendors = append(scope.Vendors, e.Vendor)
			}
		}
		switch {
		case f.Status == affected.NotListed && !q.RuledOut:
			scope.NotListed++
		case f.Status == affected.NotAffected && !q.RuledOut:
			scope.NotAffected++
		case !f.Passes(q.KEV, q.MinLabel):
			scope.Filtered++
		default:
			found = append(found, f)
		}
	}
	slices.Sort(scope.Vendors)
	scope.Similar = c.index.Similar(q.Product, matches, 10)
	slices.SortFunc(found, moreUrgent)
	return found, scope
}

// finding returns what the matched entries say about a version, with the facts
// about the vulnerability from the other files.
func (c *Checker) finding(m *affected.Match, version string) *Finding {
	// The files are built together, but can come from different builds here. A
	// record without its signal is still worth showing.
	facts, _ := c.Facts(m.Record.ID)
	f := &Finding{Facts: facts, MatchedBy: m.Via}
	verdicts := make([]affected.Verdict, len(m.Entries))
	// One verdict per entry. Sources repeat themselves, so names and statements
	// are only added when they are new.
	for i, e := range m.Entries {
		verdicts[i] = e.Judge(version)
		if name := e.Name(); !slices.Contains(f.Products, name) {
			f.Products = append(f.Products, name)
		}
		for _, text := range e.Statements() {
			if !slices.Contains(f.Versions, text) {
				f.Versions = append(f.Versions, text)
			}
		}
	}
	verdict := affected.Combine(verdicts)
	f.Status, f.FixedIn, f.FixNote = verdict.Status, verdict.FixedIn, verdict.Note
	if f.Versions == nil {
		f.Versions = []string{} // so that JSON has [] and not null
	}
	return f
}

// moreUrgent orders findings: by what is known about the version, then by
// exploitation, then the newest first.
func moreUrgent(a, b *Finding) int {
	return cmp.Or(cmp.Compare(a.Status.Rank(), b.Status.Rank()), MoreUrgent(&a.Facts, &b.Facts))
}

// MoreUrgent orders vulnerabilities by exploitation, then the newest first.
func MoreUrgent(a, b *Facts) int {
	// The pressing ones go before all others.
	pressing := func(f *Facts) int {
		if f.Pressing() {
			return 1
		}
		return 0
	}
	// On CISA's list, to break ties between equal labels.
	listed := func(f *Facts) int {
		if f.KEVAdded != "" {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(pressing(b), pressing(a)),
		cmp.Compare(slices.Index(Labels, b.Label), slices.Index(Labels, a.Label)),
		cmp.Compare(listed(b), listed(a)),
		compare(a.Risk, b.Risk, true),
		cmp.Compare(idNumber(b.ID), idNumber(a.ID)),
	)
}
