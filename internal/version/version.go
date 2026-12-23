// Package version compares version numbers the way the ecosystem they come
// from does. The schemes are those cve.cat's affected index names:
// https://cve.cat/v1/schema/affected.json.
//
// "Cannot say" is an answer here, not an error. Telling someone that a
// vulnerable version is fine is worse than telling them to look, so nothing is
// guessed. cve.cat's MCP server follows the same rules, and the two should give
// the same answers.
//
// This file has the entry points and the schemes of programming languages.
// distro.go has those of Linux distributions, and pep440.go Python's.
package version

import (
	"cmp"
	"regexp"
	"strings"
)

// schemes has the function that compares two versions, by scheme. Those of npm,
// Go, NuGet and Composer differ from semver only in corners that published
// ranges do not reach. apk has suffixes of its own ("1.2_p3"), which generic
// calls unknown where they matter.
var schemes = map[string]func(a, b string) (int, bool){
	"generic":  generic,
	"semver":   semver,
	"npm":      semver,
	"go":       semver,
	"nuget":    semver,
	"composer": semver,
	"pep440":   pep440,
	"maven":    maven,
	"gem":      gem,
	"rpm":      rpm,
	"dpkg":     dpkg,
	"apk":      generic,
}

// Compare returns -1, 0 or 1 when a is below, equal to or above b under the
// scheme. ok is false when that cannot be said with confidence. A scheme this
// program does not know is compared as "generic".
func Compare(scheme, a, b string) (order int, ok bool) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return 0, false
	}
	if a == b { // true under any scheme, even for text that is no version
		return 0, true
	}
	compare := schemes[scheme]
	if compare == nil {
		compare = generic
	}
	return compare(a, b)
}

// AtMost reports whether version is bound or lower, where bound may end in
// ".*" for "and the rest of that branch". ok is false when that cannot be said.
func AtMost(scheme, version, bound string) (yes, ok bool) {
	if strings.TrimSpace(bound) == "*" {
		return true, true
	}
	if InBranch(version, bound) {
		return true, true
	}
	// Not on the branch itself, so below its first version or above them all.
	if branch, found := strings.CutSuffix(bound, ".*"); found {
		order, ok := Compare(scheme, version, branch)
		return order < 0, ok
	}
	order, ok := Compare(scheme, version, bound)
	return order <= 0, ok
}

// InBranch reports whether bound has the form "5.10.*" and version is on that
// branch.
func InBranch(version, bound string) bool {
	branch, found := strings.CutSuffix(bound, ".*")
	if !found {
		return false
	}
	v := stripV(version)
	return v == branch || strings.HasPrefix(v, branch+".")
}

// stripV returns a version without spaces around it and without the "v" that
// git tags have in front.
func stripV(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && isDigit(s[1]) {
		return s[1:]
	}
	return s
}

// isDigit reports whether c is one of the digits 0 to 9.
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isNumber reports whether s consists of digits only.
func isNumber(s string) bool {
	for i := range len(s) {
		if !isDigit(s[i]) {
			return false
		}
	}
	return s != ""
}

// compareNumbers compares two texts of digits as numbers. It never converts
// them, because some versions are dates and hashes too long for an integer.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// at returns the i-th part, or missing beyond the end.
func at(parts []string, i int, missing string) string {
	if i < len(parts) {
		return parts[i]
	}
	return missing
}

// generic compares versions of which nothing is known but the dots: part by
// part, as numbers where both are. Missing parts at the end count as 0, so
// "5.4" equals "5.4.0".
func generic(a, b string) (int, bool) {
	pa, pb := strings.Split(stripV(a), "."), strings.Split(stripV(b), ".")
	for i := range max(len(pa), len(pb)) {
		x, y := at(pa, i, "0"), at(pb, i, "0")
		if x == y {
			continue
		}
		// A part can have more behind its number, such as "20p2" or "3-rc1".
		// Different numbers settle it. With the same number it depends on what
		// the rest means (a patch, or a pre-release?), so nobody can say.
		nx, restX := leadingNumber(x)
		ny, restY := leadingNumber(y)
		if nx == "" || ny == "" {
			return 0, false
		}
		if order := compareNumbers(nx, ny); order != 0 {
			return order, true
		}
		if restX != "" || restY != "" {
			return 0, false
		}
	}
	return 0, true
}

// leadingNumber splits a text into the digits it starts with and the rest.
func leadingNumber(s string) (number, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// semverForm is wider than https://semver.org: it takes one to four numbers
// (NuGet has four), and a pre-release without a dash if it starts with one of
// the usual words, such as "1.0rc1". Build metadata after "+" is not captured,
// as it plays no part in the order.
var semverForm = regexp.MustCompile(`(?i)^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?` +
	`(?:-?((?:alpha|beta|rc|pre|preview|dev|a|b)[0-9A-Za-z.-]*|-[0-9A-Za-z.-]+))?` +
	`(?:\+[0-9A-Za-z.-]+)?$`)

// semver compares semantic versions, and falls back to generic when one of the
// two is not of that form.
func semver(a, b string) (int, bool) {
	ma, mb := semverForm.FindStringSubmatch(a), semverForm.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return generic(a, b)
	}
	// Groups 1 to 4 are the numbers; one that is missing is empty, which
	// compares as 0.
	for i := 1; i <= 4; i++ {
		if order := compareNumbers(ma[i], mb[i]); order != 0 {
			return order, true
		}
	}
	return comparePrerelease(ma[5], mb[5]), true
}

// comparePrerelease compares the pre-release parts of two semantic versions
// with the same numbers. An empty one is the release itself, which is above all
// its pre-releases.
func comparePrerelease(a, b string) int {
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' })
	}
	pa, pb := split(strings.ToLower(a)), split(strings.ToLower(b))
	// The first part that differs decides. Numbers are below words.
	for i := range min(len(pa), len(pb)) {
		x, y := pa[i], pb[i]
		order := 0
		switch {
		case isNumber(x) && isNumber(y):
			order = compareNumbers(x, y)
		case isNumber(x):
			order = -1
		case isNumber(y):
			order = 1
		default:
			order = strings.Compare(x, y)
		}
		if order != 0 {
			return order
		}
	}
	return cmp.Compare(len(pa), len(pb))
}

// mavenForm covers numbers with at most one qualifier, such as "2.0-beta9".
// Maven's own rules for anything longer are intricate, so that is "cannot say".
var mavenForm = regexp.MustCompile(`^(\d+(?:\.\d+)*)(?:[-.]?([A-Za-z]+)[-.]?(\d*))?$`)

// mavenQualifiers ranks the qualifiers Maven knows. The release has none, or one
// of those that share its rank. See
// https://maven.apache.org/pom.html#version-order-specification.
var mavenQualifiers = map[string]int{
	"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
	"snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7,
}

// maven compares versions as Maven does, for the common forms.
func maven(a, b string) (int, bool) {
	ma, mb := mavenForm.FindStringSubmatch(a), mavenForm.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, false
	}
	na, nb := strings.Split(ma[1], "."), strings.Split(mb[1], ".")
	for i := range max(len(na), len(nb)) {
		if order := compareNumbers(at(na, i, "0"), at(nb, i, "0")); order != 0 {
			return order, true
		}
	}
	qa, qb := strings.ToLower(ma[2]), strings.ToLower(mb[2])
	ra, knownA := mavenQualifiers[qa]
	rb, knownB := mavenQualifiers[qb]
	if !knownA || !knownB {
		// Such as "jre8" and "android". They can be the same, but not ordered.
		return 0, qa == qb && ma[3] == mb[3]
	}
	return cmp.Or(cmp.Compare(ra, rb), compareNumbers(ma[3], mb[3])), true
}

// gemForm is what a gem version may consist of, and gemParts its parts.
var (
	gemForm  = regexp.MustCompile(`^[0-9a-z.]+$`)
	gemParts = regexp.MustCompile(`[0-9]+|[a-z]+`)
)

// gem compares versions as RubyGems does: runs of digits and of letters are
// parts of their own, and letters mark a pre-release, so they are below any
// number, missing ones included.
func gem(a, b string) (int, bool) {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if !gemForm.MatchString(a) || !gemForm.MatchString(b) {
		return 0, false
	}
	pa, pb := gemParts.FindAllString(a, -1), gemParts.FindAllString(b, -1)
	for i := range max(len(pa), len(pb)) {
		x, y := at(pa, i, "0"), at(pb, i, "0")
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
			return order, true
		}
	}
	return 0, true
}
