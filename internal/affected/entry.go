// Package affected answers two questions from cve.cat's index of affected
// products (/v1/affected.json): which vulnerabilities name a product, and
// whether a version of it is among the affected ones. The format and its rules
// are at https://cve.cat/v1/schema/affected.json.
//
// This file has the format and the judgment of one version. index.go finds
// products, and purl.go reads package URLs.
package affected

import (
	"strings"

	"github.com/cve-cat/cvecat-cli/internal/version"
)

// Record is one vulnerability and what it affects.
type Record struct {
	ID       string  `json:"id"`
	Affected []Entry `json:"affected"`
}

// Entry is what one source says about one product or package. A record can have
// several for the same product; see Combine.
type Entry struct {
	Source string `json:"source"` // "cvelist", or "osv:" and an ID
	Vendor string `json:"vendor"`
	// VendorSlug is the vendor's name in cve.cat's addresses; "" for OSV entries.
	VendorSlug string `json:"vendor_slug"`
	Product    string `json:"product"`
	Ecosystem  string `json:"ecosystem"` // as OSV names it; in CVE records a URL, or nothing
	Package    string `json:"package"`
	PURL       string `json:"purl"` // only where cve.cat did not have to guess

	Ranges        []Range      `json:"ranges"`         // affected
	ExactVersions []string     `json:"exact_versions"` // affected, listed one by one
	Unaffected    []Unaffected `json:"unaffected"`
	DefaultStatus string       `json:"default_status"` // of versions not listed; "" when not stated
	Raw           []string     `json:"raw"`            // statements cve.cat could not read
}

// Range is a range of affected versions, with at most one of the three ends.
type Range struct {
	Scheme       string `json:"scheme"`        // how to compare; see package version
	Introduced   string `json:"introduced"`    // the first affected version; "0" for all from the start
	Fixed        string `json:"fixed"`         // the first version that is not affected any more
	LastAffected string `json:"last_affected"` // still affected; can be a branch, such as "5.4.*"
	Limit        string `json:"limit"`         // like Fixed, but not said to have the fix
}

// Unaffected is a version, or a range of versions, that a source states is not
// affected.
type Unaffected struct {
	Scheme  string `json:"scheme"`
	Version string `json:"version"` // exactly this one; the others are empty then
	From    string `json:"from"`    // the first; empty for all from the start
	Before  string `json:"before"`  // the first that is not in the range any more
	Through string `json:"through"` // the last in the range; can be a branch, such as "5.10.*"
}

// Status is what can be said about a version. Scripts depend on these words,
// most of which cve.cat's MCP server uses too.
type Status string

// The statuses, strongest first.
const (
	// IsAffected: a source states it.
	IsAffected Status = "affected"
	// Unknown: the version could not be compared, or the source's statement
	// could not be read. Somebody has to look.
	Unknown Status = "unknown"
	// NoVersionGiven: the user did not name a version to judge.
	NoVersionGiven Status = "version_not_given"
	// NotStated: a source names the product, but no versions.
	NotStated Status = "versions_not_stated"
	// NotListed: outside the ranges listed, and the source does not say what
	// that means. Never call it "not affected": nobody has said that.
	NotListed Status = "not_in_listed_ranges"
	// Named: the changelog of the installed package names the vulnerability, so
	// the distribution has most likely fixed it there. This one is not from
	// cve.cat but from the machine, and only a scan can find it.
	Named Status = "named_in_changelog"
	// NotAffected: a source states it.
	NotAffected Status = "unaffected_per_source"
)

// rank orders the statuses for Combine and for sorting.
var rank = map[Status]int{
	IsAffected: 0, Unknown: 1, NoVersionGiven: 1, NotStated: 2, NotListed: 3, Named: 3, NotAffected: 4,
}

// Rank returns the place of a status among the others, the most urgent first.
func (s Status) Rank() int { return rank[s] }

// RuledOut reports that the sources give no reason to worry about the version:
// it is outside what they list, they state that it is not affected, or it seems
// to be fixed already.
func (s Status) RuledOut() bool { return s == NotListed || s == Named || s == NotAffected }

// Verdict is the judgment of one version.
type Verdict struct {
	Status  Status
	FixedIn string // the version to go to, when a source states one
	Note    string // where FixedIn comes from, or why it is empty
}

// answer is yes, no, or "cannot say", for questions about versions.
type answer int

const (
	no answer = iota
	yes
	unsure
)

// toAnswer turns the two results of a comparison into an answer.
func toAnswer(is, ok bool) answer {
	switch {
	case !ok:
		return unsure
	case is:
		return yes
	}
	return no
}

// inRange answers whether v is between two versions under a scheme: at or above
// from, and below before or at most through. A bound that is empty is no bound.
// Ranges of affected and of unaffected versions both come down to this.
func inRange(scheme, v, from, before, through string) answer {
	if from != "" {
		if order, ok := version.Compare(scheme, v, from); !ok {
			return unsure
		} else if order < 0 {
			return no
		}
	}
	switch {
	case before != "":
		order, ok := version.Compare(scheme, v, before)
		return toAnswer(order < 0, ok)
	case through != "":
		return toAnswer(version.AtMost(scheme, v, through))
	}
	return yes
}

// has answers whether v is in the range of affected versions.
func (r *Range) has(v string) answer {
	from := r.Introduced
	if from == "0" { // "from the start", and not a version to compare with
		from = ""
	}
	before := r.Fixed
	if before == "" {
		before = r.Limit
	}
	return inRange(r.Scheme, v, from, before, r.LastAffected)
}

// has answers whether v is the unaffected version, or in the range of them.
func (u *Unaffected) has(v string) answer {
	if u.Version != "" {
		order, ok := version.Compare(u.Scheme, v, u.Version)
		return toAnswer(order == 0, ok)
	}
	return inRange(u.Scheme, v, u.From, u.Before, u.Through)
}

// Judge returns what the entry says about version v, which can be "" if there
// is none to judge. The order of the steps is the one cve.cat documents: a
// statement that v is unaffected wins, then the affected versions, then the
// default.
func (e *Entry) Judge(v string) Verdict {
	if len(e.Ranges)+len(e.ExactVersions)+len(e.Unaffected)+len(e.Raw) == 0 {
		return Verdict{Status: NotStated}
	}
	if v == "" {
		return Verdict{Status: NoVersionGiven}
	}

	// Set once something could not be compared. From then on only Unknown is
	// honest, unless a later statement settles it with certainty.
	doubt := false
	for i := range e.Unaffected {
		switch e.Unaffected[i].has(v) {
		case yes:
			return Verdict{Status: NotAffected}
		case unsure:
			doubt = true
		}
	}
	for i := range e.Ranges {
		r := &e.Ranges[i]
		in := r.has(v)
		if in == no {
			continue
		}
		// With doubt, an "unaffected" statement might apply and would win.
		if in == unsure || doubt {
			doubt = true
			continue
		}
		switch {
		case r.Fixed != "":
			return Verdict{IsAffected, r.Fixed, "fixed version stated by the source"}
		case r.LastAffected != "":
			return Verdict{IsAffected, "", "last affected version stated: " + r.LastAffected}
		case r.Limit != "":
			return Verdict{IsAffected, r.Limit, "end of the affected range stated by the source"}
		}
		return e.nextUnaffected(v)
	}
	for _, exact := range e.ExactVersions {
		// Not comparable means not the same here, which is all that counts.
		if order, ok := version.Compare("generic", v, exact); ok && order == 0 && !doubt {
			if len(e.Unaffected) > 0 {
				return e.nextUnaffected(v)
			}
			return Verdict{IsAffected, "", "listed as an affected version"}
		}
	}
	// A statement nobody could read may well be about v.
	if doubt || len(e.Raw) > 0 {
		return Verdict{Status: Unknown}
	}
	switch e.DefaultStatus {
	case "affected":
		return e.nextUnaffected(v)
	case "unaffected":
		return Verdict{Status: NotAffected}
	}
	return Verdict{Status: NotListed}
}

// nextUnaffected returns the verdict for an affected version v whose fix is only
// stated as "unaffected from X on", which is how the Linux kernel does it, once
// per branch. X counts as the fix if it is on v's branch.
func (e *Entry) nextUnaffected(v string) Verdict {
	next, onBranch := "", false
	// Find the lowest start of an unaffected range above v, where one on v's own
	// branch beats any other.
	for _, u := range e.Unaffected {
		start := u.From
		if start == "" {
			start = u.Version
		}
		if order, ok := version.Compare(u.Scheme, start, v); !ok || order <= 0 {
			continue
		}
		same := version.InBranch(v, u.Through)
		order, _ := version.Compare(u.Scheme, start, next)
		if next == "" || same && !onBranch || same == onBranch && order < 0 {
			next, onBranch = start, same
		}
	}
	switch {
	case next == "":
		return Verdict{IsAffected, "", "no fixed version stated"}
	case onBranch:
		return Verdict{IsAffected, next, "first unaffected version on this branch"}
	}
	// Moving to another branch is a bigger step than a fix, and the user's to
	// decide, so it is only mentioned.
	return Verdict{IsAffected, "", "no fix stated for this branch; the next version stated unaffected is " + next}
}

// Combine returns the verdict of a record, given those of its entries for one
// product. Affected per any entry is affected: the kernel's records, for one,
// put the branches a bug was backported to into an entry of their own.
func Combine(verdicts []Verdict) Verdict {
	best := Verdict{Status: NotStated}
	for i, v := range verdicts {
		stronger := v.Status.Rank() < best.Status.Rank()
		addsFix := v.Status == IsAffected && best.Status == IsAffected && best.FixedIn == "" && v.FixedIn != ""
		if i == 0 || stronger || addsFix {
			best = v
		}
	}
	return best
}

// HasName reports whether the source names a product at all, and not "n/a" or
// the like.
func (e *Entry) HasName() bool {
	return !placeholder[squash(e.Product)] || !placeholder[squash(e.Package)]
}

// OfVendor reports whether the product is from a vendor, given the vendor's name
// or a part of it. Case and punctuation do not matter.
func (e *Entry) OfVendor(name string) bool { return e.ofVendor(squash(name)) }

// ofVendor is OfVendor for a name that went through squash already, as an index
// compares one with thousands of entries. "" is any vendor.
func (e *Entry) ofVendor(name string) bool {
	// The slug is cve.cat's name for the vendor, and the same for all spellings.
	return strings.Contains(squash(e.Vendor), name) || squash(e.VendorSlug) == name
}

// Name returns the product with its vendor, as the source spells them. The
// vendor is left out if the product's name starts with it. A package without a
// vendor gets its ecosystem instead, as in "tar (npm)", which is not GNU tar.
func (e *Entry) Name() string {
	name := e.Product
	if name == "" {
		name = e.Package
	}
	if e.Vendor == "" && e.ofLanguage() {
		return name + " (" + e.Ecosystem + ")"
	}
	if strings.HasPrefix(strings.ToLower(name), strings.ToLower(e.Vendor)) {
		return name
	}
	return e.Vendor + " " + name
}

// Statements returns what the entry says about versions, one short text each,
// such as ">= 1.0, < 1.2".
func (e *Entry) Statements() []string {
	var out []string
	for _, r := range e.Ranges {
		from := r.Introduced
		if from == "0" {
			from = ""
		}
		before := r.Fixed
		if before == "" {
			before = r.Limit
		}
		out = append(out, rangeText(from, before, r.LastAffected))
	}
	// Some sources list hundreds of versions. The first ten show the pattern.
	const most = 10
	if n := len(e.ExactVersions); n > most {
		out = append(out, "= "+strings.Join(e.ExactVersions[:most], ", ")+", ...")
	} else if n > 0 {
		out = append(out, "= "+strings.Join(e.ExactVersions, ", "))
	}
	for _, u := range e.Unaffected {
		text := u.Version
		if text == "" {
			text = rangeText(u.From, u.Before, u.Through)
		}
		out = append(out, "unaffected: "+text)
	}
	for _, raw := range e.Raw {
		out = append(out, "not machine-readable: "+raw)
	}
	if e.DefaultStatus == "affected" || e.DefaultStatus == "unaffected" {
		out = append(out, "other versions: "+e.DefaultStatus)
	}
	return out
}

// rangeText words a range. Its arguments are those of inRange.
func rangeText(from, before, through string) string {
	var parts []string
	if from != "" {
		parts = append(parts, ">= "+from)
	}
	if before != "" {
		parts = append(parts, "< "+before)
	} else if through != "" {
		parts = append(parts, "<= "+through)
	}
	if len(parts) == 0 {
		return "all versions"
	}
	return strings.Join(parts, ", ")
}
