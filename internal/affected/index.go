// Finding the vulnerabilities that name a product. Names must be the same, not
// just similar, once case and punctuation are ignored: "openssl" is in the name
// of many products that are not OpenSSL.

package affected

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Product is what to look for: a name, a package URL, or both.
type Product struct {
	Name      string
	PURL      *PURL
	Vendor    string // part of the vendor's name is enough; "" for any
	Ecosystem string // as OSV names it; "" for that of the package URL, or any
	// Distro means that the name is that of a distribution's package. Those of
	// npm, PyPI and so on are then other software: GNU tar is not npm's "tar".
	Distro bool
	// StripSuffixes also looks for the name without the usual endings of
	// distribution subpackages, so "openssh-server" finds OpenSSH.
	StripSuffixes bool
}

// SearchName returns the name to show and to find similar ones by.
func (p Product) SearchName() string {
	if p.Name == "" && p.PURL != nil {
		return p.PURL.Name
	}
	return p.Name
}

// Match is a vulnerability that names the product.
type Match struct {
	Record  *Record
	Entries []*Entry // those that name the product, and no others
	Via     string   // how they were found, for the user to judge the match
}

// place is where an entry is: records[record].Affected[entry].
type place struct{ record, entry int }

// Index finds entries by name. It pays off from the second lookup, and checking
// a whole system makes thousands.
type Index struct {
	records []Record
	byName  map[string][]place // by squashed product and package name
	byPURL  map[string][]place // by PURL.key
}

// NewIndex returns an index of records, which must not change afterwards.
func NewIndex(records []Record) *Index {
	x := &Index{records: records, byName: map[string][]place{}, byPURL: map[string][]place{}}
	for r := range records {
		for n := range records[r].Affected {
			e, at := &records[r].Affected[n], place{r, n}
			// An entry often has the same name as product and as package. It
			// must be listed under it only once.
			var keys []string
			for _, name := range []string{e.Product, e.Package} {
				if placeholder[squash(name)] { // or "n/a" would get the short name "a"
					continue
				}
				for _, form := range []string{name, shortName(name)} {
					if key := squash(form); !placeholder[key] && !slices.Contains(keys, key) {
						keys = append(keys, key)
					}
				}
			}
			for _, key := range keys {
				x.byName[key] = append(x.byName[key], at)
			}
			if p, ok := ParsePURL(e.PURL); ok {
				x.byPURL[p.key()] = append(x.byPURL[p.key()], at)
			}
		}
	}
	return x
}

// placeholder has the squashed names that stand for "none given" in CVE records.
var placeholder = map[string]bool{
	"": true, "na": true, "unspecified": true, "unknown": true, "all": true, "none": true,
}

// squash returns a name with nothing but its letters and digits, in lower case,
// which is how names are compared: sources write "Log4j-Core" and "log4j_core".
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// shortName returns the last part of a name with a group in front, such as
// Maven's "group:artifact", or the name itself. npm's "@scope/name" stays whole:
// "@babel/core" is not "core", which would match Drupal's.
func shortName(s string) string {
	if strings.HasPrefix(s, "@") {
		return s
	}
	return s[strings.LastIndexAny(s, ":/")+1:]
}

// subpackage matches the usual endings of distribution subpackages.
var subpackage = regexp.MustCompile(`(?i)[-_.](?:server|servers|client|clients|libs|lib|common|core|devel|dev|utils|tools|` +
	`bin|data|daemon|runtime)$`)

// StripSuffix returns a name without the usual endings of distribution
// subpackages: "openssl-libs" becomes "openssl". It returns "" when there are
// none, or when too little would be left to be a name.
func StripSuffix(name string) string {
	name = strings.TrimSpace(name)
	short := name
	for range 2 { // such as "openssh-server-common"; three do not occur
		short = subpackage.ReplaceAllString(short, "")
	}
	if key := squash(short); short == name || len(key) < 2 || placeholder[key] {
		return ""
	}
	return short
}

// kernelPackage matches what distributions call the Linux kernel, which CVE
// records call product "Linux" of vendor "Linux".
var kernelPackage = regexp.MustCompile(`(?i)^(?:kernel(?:-(?:core|modules|default|rt|uek|lt|ml|64k))?|linux-image-.+|` +
	`linux-kernel|linuxkernel|linux-(?:lts|zen|hardened|rt|rt-lts|cachyos(?:-.+)?)|linux-signed(?:-.+)?)$`)

// IsKernel reports whether a name stands for the Linux kernel.
func IsKernel(name string) bool {
	return strings.EqualFold(name, "linux") || kernelPackage.MatchString(name)
}

// Find returns the vulnerabilities that name the product, by ID. Each says in
// Via which of the ways below found it first, the surest one being the first.
func (x *Index) Find(p Product) []*Match {
	found := map[int]*Match{} // by index of the record
	add := func(places []place, via string, keep func(*Entry) bool) {
		for _, at := range places {
			e := &x.records[at.record].Affected[at.entry]
			if !keep(e) {
				continue
			}
			m := found[at.record]
			if m == nil {
				m = &Match{Record: &x.records[at.record], Via: via}
				found[at.record] = m
			}
			if !slices.Contains(m.Entries, e) {
				m.Entries = append(m.Entries, e)
			}
		}
	}
	vendor := squash(p.Vendor)
	rightVendor := func(e *Entry) bool { return e.ofVendor(vendor) }
	ecosystem := p.Ecosystem
	if ecosystem == "" && p.PURL != nil {
		ecosystem = ecosystems[p.PURL.Type]
	}
	// Names are only unique within an ecosystem. CVE records seldom give one, and
	// then as a URL, so only OSV's can rule an entry out.
	distro := p.Distro || p.PURL != nil && distroTypes[p.PURL.Type]
	rightPlace := func(e *Entry) bool {
		have, _, _ := strings.Cut(e.Ecosystem, ":") // OSV can add a release, as in "Debian:12"
		return rightVendor(e) && !(distro && e.ofLanguage()) &&
			(ecosystem == "" || have == "" || strings.HasPrefix(e.Ecosystem, "http") || strings.EqualFold(have, ecosystem))
	}

	var names []string
	if p.PURL != nil {
		add(x.byPURL[p.PURL.key()], "purl", rightVendor)
		// Without the namespace it is still the same software, but not in npm.
		if p.PURL.Namespace == "" || p.PURL.Type != "npm" {
			names = append(names, p.PURL.Name)
		}
		if p.PURL.Namespace != "" {
			names = append(names, p.PURL.Namespace+"/"+p.PURL.Name)
		}
	}
	if !placeholder[squash(p.Name)] {
		names = append(names, p.Name, shortName(p.Name))
	}
	byName := func(name, via string) {
		if key := squash(name); !placeholder[key] {
			add(x.byName[key], via, rightPlace)
		}
	}
	for _, name := range names {
		byName(name, "name")
	}
	if p.StripSuffixes {
		for _, name := range names {
			if short := StripSuffix(name); short != "" {
				byName(short, "name after suffix strip ("+name+" to "+short+")")
			}
		}
	}
	if slices.ContainsFunc(names, kernelPackage.MatchString) {
		add(x.byName["linux"], "name alias (kernel package to the Linux kernel)", func(e *Entry) bool {
			return rightVendor(e) && strings.Contains(squash(e.Vendor), "linux") && squash(e.Product) == "linux"
		})
	}

	matches := make([]*Match, 0, len(found))
	for _, m := range found {
		matches = append(matches, m)
	}
	slices.SortFunc(matches, func(a, b *Match) int { return cmp.Compare(a.Record.ID, b.Record.ID) })
	return matches
}

// Similar returns up to limit products whose names contain that of p, or are
// contained in it, for "did you mean". Those in most vulnerabilities come first.
// Names that are in found, which is what Find returned for p, are left out.
func (x *Index) Similar(p Product, found []*Match, limit int) []string {
	want, wantVendor := squash(p.SearchName()), squash(p.Vendor)
	if placeholder[want] {
		return nil
	}
	known := map[string]bool{}
	for _, m := range found {
		for _, e := range m.Entries {
			known[squash(e.Product)] = true
		}
	}
	count := map[string]int{}
	for r := range x.records {
		for n := range x.records[r].Affected {
			e := &x.records[r].Affected[n]
			have := squash(e.Product)
			// Short names, such as "go", are contained in almost anything. A name
			// inside the one asked for is only a guess, for when nothing matched.
			similar := strings.Contains(have, want) ||
				len(found) == 0 && len(have) >= 4 && strings.Contains(want, have)
			if similar && !known[have] && !placeholder[have] && strings.Contains(squash(e.Vendor), wantVendor) {
				// The vendor goes behind, so that the name can be copied and
				// searched for.
				name := e.Name()
				if e.Vendor != "" && name != e.Product {
					name = e.Product + " (" + e.Vendor + ")"
				}
				count[name]++
			}
		}
	}
	names := make([]string, 0, len(count))
	for n := range count {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(count[b], count[a]), strings.Compare(a, b))
	})
	return names[:min(limit, len(names))]
}
