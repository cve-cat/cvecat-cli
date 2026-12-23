// Python's version scheme, as specified in PEP 440:
// https://packaging.python.org/en/latest/specifications/version-specifiers/.

package version

import (
	"cmp"
	"regexp"
	"strings"
)

// pep440Form follows the regular expression in the specification's appendix,
// spelling variants included ("1.0-alpha.1" is "1.0a1").
var pep440Form = regexp.MustCompile(`^v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)` +
	`(?:[-_.]?(?P<pre>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<preN>\d*))?` +
	`(?P<post>-(?P<postN1>\d+)|[-_.]?(?:post|rev|r)[-_.]?(?P<postN2>\d*))?` +
	`(?P<dev>[-_.]?dev[-_.]?(?P<devN>\d*))?` +
	`(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// pep440Pre ranks the kinds of pre-release, spelling variants included.
var pep440Pre = map[string]int{
	"a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3,
}

// The ranks that a version without a pre-release gets among those that have
// one, whose ranks are 1 to 3.
const (
	devOfRelease = 0 // "1.0.dev1" comes before "1.0a1"
	noPrerelease = 4 // "1.0" and "1.0.post1" come after "1.0rc1"
)

// pep440 compares two Python versions, if both are valid ones.
func pep440(a, b string) (int, bool) {
	ma, mb := pep440Form.FindStringSubmatch(strings.ToLower(a)), pep440Form.FindStringSubmatch(strings.ToLower(b))
	if ma == nil || mb == nil {
		return 0, false
	}
	// Reads a named part of a match, or "" if the version does not have it.
	part := func(m []string, name string) string { return m[pep440Form.SubexpIndex(name)] }

	if order := compareNumbers(part(ma, "epoch"), part(mb, "epoch")); order != 0 {
		return order, true
	}
	ra, rb := strings.Split(part(ma, "release"), "."), strings.Split(part(mb, "release"), ".")
	for i := range max(len(ra), len(rb)) {
		if order := compareNumbers(at(ra, i, "0"), at(rb, i, "0")); order != 0 {
			return order, true
		}
	}

	// Where a version stands among the pre-releases of its release.
	pre := func(m []string) int {
		switch {
		case part(m, "pre") != "":
			return pep440Pre[part(m, "pre")]
		case part(m, "post") == "" && part(m, "dev") != "":
			return devOfRelease
		}
		return noPrerelease
	}
	// 1 for a version that has the named part, else 0.
	has := func(m []string, name string) int {
		if part(m, name) != "" {
			return 1
		}
		return 0
	}
	// Each line only counts if those above it are equal: a post-release is
	// above the version it follows, and a dev release below the one it leads to.
	return cmp.Or(
		cmp.Compare(pre(ma), pre(mb)),
		compareNumbers(part(ma, "preN"), part(mb, "preN")),
		cmp.Compare(has(ma, "post"), has(mb, "post")),
		compareNumbers(part(ma, "postN1")+part(ma, "postN2"), part(mb, "postN1")+part(mb, "postN2")),
		cmp.Compare(has(mb, "dev"), has(ma, "dev")), // turned round: having it is lower
		compareNumbers(part(ma, "devN"), part(mb, "devN")),
		compareLocal(part(ma, "local"), part(mb, "local")),
	), true
}

// compareLocal compares local versions, the part after "+". Having none is
// lowest, and words are below numbers (in semver it is the other way round).
func compareLocal(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	pa, pb := split(a), split(b)
	for i := range min(len(pa), len(pb)) {
		x, y := pa[i], pb[i]
		order := 0
		switch {
		case isNumber(x) && isNumber(y):
			order = compareNumbers(x, y)
		case isNumber(x):
			order = 1
		case isNumber(y):
			order = -1
		default:
			order = strings.Compare(x, y)
		}
		if order != 0 {
			return order
		}
	}
	return cmp.Compare(len(pa), len(pb))
}
