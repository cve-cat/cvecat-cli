// What changed lately: the file changes.json, which lists each time a
// vulnerability with a signal got worse, and which of those a job has seen.

package site

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ChangeKinds are the kinds of change known here. The file may get others, and
// those are passed on as they are.
var ChangeKinds = []string{"kev", "ransomware", "tier", "epss", "risk"}

// Change is one thing that got worse about one vulnerability. Scripts depend on
// the names.
type Change struct {
	At   time.Time `json:"at"` // when cve.cat saw it
	Kind string    `json:"kind"`
	// From and To are the values before and after. Their type depends on the
	// kind: a label, a date, a probability or a score. From can be null.
	From json.RawMessage `json:"from"`
	To   json.RawMessage `json:"to"`
	Text string          `json:"text"` // the change in words
	// Facts are the vulnerability's as they are now, not as of the change.
	Facts
	Products []string `json:"products"`
}

// ChangeList is the file with the changes of the last 30 days.
type ChangeList struct {
	Built    time.Time
	Since    string // the day it reaches back to
	Changes  []*Change
	checker  *Checker
	tracking string // the day cve.cat began to record changes
}

// Changes returns the recent changes, the newest first, with the facts about
// each vulnerability.
func (s *Site) Changes() (*ChangeList, error) {
	var doc struct {
		Built    time.Time `json:"generated_at"`
		Since    string    `json:"since"`
		Tracking string    `json:"tracking_since"`
		Changes  []*Change `json:"changes"`
	}
	if err := s.get("v1/changes.json", &doc); err != nil {
		return nil, err
	}
	checker, err := s.Checker()
	if err != nil {
		return nil, err
	}
	for _, c := range doc.Changes {
		c.Text = describe(c.Kind, c.From, c.To)
		c.Facts, _ = checker.Facts(c.ID)
		c.Products = checker.Affects(c.ID)
		if c.Products == nil {
			c.Products = []string{} // so that JSON has [] and not null
		}
	}
	return &ChangeList{Built: doc.Built, Since: doc.Since, Changes: doc.Changes, checker: checker, tracking: doc.Tracking}, nil
}

// Start returns the first day the list can say anything about: nothing was
// recorded before.
func (l *ChangeList) Start() string { return max(l.Since, l.tracking) }

// OfVendor reports whether a change is about a product of a vendor, given the
// vendor's name or a part of it.
func (l *ChangeList) OfVendor(c *Change, vendor string) bool {
	return l.checker.OfVendor(c.ID, vendor)
}

// Key returns what identifies a change, as cve.cat documents it, for telling
// which were seen before.
func (c *Change) Key() string { return c.At.UTC().Format(time.RFC3339) + " " + c.ID + " " + c.Kind }

// describe returns a change in words, to go behind a date.
func describe(kind string, from, to json.RawMessage) string {
	// A value as text: without quotes, and "" for null.
	value := func(raw json.RawMessage) string {
		var v any
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber() // keep a number as it is written
		if dec.Decode(&v) != nil {
			return ""
		}
		return Text(v)
	}
	before, after := value(from), value(to)
	switch kind {
	case "kev":
		return "added to CISA KEV"
	case "ransomware":
		return "ransomware use reported"
	case "tier":
		if before == "" {
			return "first risk label: " + after
		}
		return "risk label from " + before + " to " + after
	case "epss":
		var p, q float64
		if json.Unmarshal(to, &q) == nil {
			after = fmt.Sprintf("%.1f%%", q*100)
		}
		if before != "" && json.Unmarshal(from, &p) == nil {
			before = fmt.Sprintf("%.1f%%", p*100)
		}
		kind = "EPSS"
	}
	if before == "" {
		return kind + " " + after
	}
	return kind + " from " + before + " to " + after
}
