// Vendors: finding one by name, and its feed of new records, summaries and
// changes.

package site

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// Vendor is a vendor in cve.cat's list. Spellings of one company are joined.
type Vendor struct {
	Slug      string `json:"slug"` // its name in addresses, unique
	Name      string `json:"name"`
	Records   int    `json:"records"`   // CVE records that name it
	Exploited int    `json:"exploited"` // of those, how many are known exploited
	KEV       int    `json:"kev"`       // and how many are in CISA KEV
	SameAs    string `json:"same_as,omitempty"`
}

// VendorEntry is something that happened to a vendor's records.
type VendorEntry struct {
	At time.Time `json:"at"`
	// Kind is "record" (a new one), "summary" (one was approved), "change" or
	// "rollup" (many EPSS changes in one entry, without an ID).
	Kind  string `json:"kind"`
	ID    string `json:"id,omitempty"`
	Title string `json:"title"`
	// Facts are the vulnerability's as they are now. Nil without an ID.
	Facts *Facts `json:"now"`
}

// VendorFeed is a vendor's newest entries.
type VendorFeed struct {
	Vendor  *Vendor        `json:"vendor"`
	Feed    string         `json:"feed"` // the same as an Atom feed
	Updated time.Time      `json:"updated"`
	Entries []*VendorEntry `json:"entries"`
}

// Vendors returns all vendors that have a feed: those with a few records, or
// any that is exploited.
func (s *Site) Vendors() ([]*Vendor, time.Time, error) {
	var doc struct {
		Built   time.Time `json:"generated_at"`
		Vendors []*Vendor `json:"vendors"`
	}
	err := s.get("v1/vendors.json", &doc)
	return doc.Vendors, doc.Built, err
}

// FindVendor returns the vendor that a name means, or else those it could mean,
// the one with the most records first. Case and punctuation do not matter.
func FindVendor(vendors []*Vendor, name string) (*Vendor, []*Vendor) {
	want := letters(name)
	if want == "" {
		return nil, nil
	}
	var close []*Vendor
	// From the strictest reading to the loosest. The first one that anything
	// fits decides: "palo alto" is no question, although another vendor calls
	// itself "a Palo Alto Networks company".
	for _, fits := range []func(v *Vendor) bool{
		func(v *Vendor) bool { return v.Slug == strings.ToLower(name) },
		func(v *Vendor) bool { return letters(v.Name) == want },
		func(v *Vendor) bool { return strings.HasPrefix(letters(v.Name), want) },
		func(v *Vendor) bool { return strings.Contains(letters(v.Name), want) },
	} {
		for _, v := range vendors {
			if fits(v) {
				close = append(close, v)
			}
		}
		if len(close) > 0 {
			break
		}
	}
	if len(close) == 1 {
		v := close[0]
		// The names of vendors joined into another still work.
		if i := slices.IndexFunc(vendors, func(o *Vendor) bool { return o.Slug == v.SameAs }); v.SameAs != "" && i >= 0 {
			return vendors[i], nil
		}
		return v, nil
	}
	// Vendors joined into another are no choice of their own.
	close = slices.DeleteFunc(close, func(v *Vendor) bool { return v.SameAs != "" })
	if len(close) == 1 {
		return close[0], nil
	}
	slices.SortStableFunc(close, func(a, b *Vendor) int { return cmp.Compare(b.Records, a.Records) })
	return nil, close
}

// letters returns a name in lower case and with letters and digits only, of
// any alphabet.
func letters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// slugForm matches the slugs vendors have. Anything else could change which
// path is asked for.
var slugForm = regexp.MustCompile(`^[a-z0-9-]+$`)

// VendorFeed returns the newest entries of a vendor from the list.
func (s *Site) VendorFeed(v *Vendor) (*VendorFeed, error) {
	path := "v1/vendors/" + v.Slug + ".json"
	if !slugForm.MatchString(v.Slug) {
		return nil, &fetch.Unavailable{URL: s.Fetch.BaseURL + "/v1/vendors.json", Reason: "it has an unexpected name for " + v.Name}
	}
	var doc struct {
		Feed    string         `json:"feed"`
		Updated time.Time      `json:"updated"`
		Entries []*VendorEntry `json:"entries"`
	}
	if err := s.get(path, &doc); err != nil {
		return nil, err
	}
	checker, err := s.Checker()
	if err != nil {
		return nil, err
	}
	for _, e := range doc.Entries {
		if e.ID != "" {
			facts, known := checker.Facts(e.ID)
			if !known {
				// The feed links every entry's page, so it exists.
				facts.URL = s.Fetch.BaseURL + "/" + e.ID + "/"
			}
			e.Facts = &facts
			// Titles start with what the other fields say, for feed readers:
			// "[cve.cat High] CVE-2026-1: ...".
			if _, rest, ok := strings.Cut(e.Title, e.ID+": "); ok {
				e.Title = rest
			}
		}
	}
	return &VendorFeed{Vendor: v, Feed: doc.Feed, Updated: doc.Updated, Entries: doc.Entries}, nil
}
