// The version schemes of Linux distributions, and how to get from a
// distribution's version to that of the software in the package.

package version

import (
	"cmp"
	"regexp"
	"strings"
)

// Package managers whose versions Upstream can read, by the names of their
// package URL types.
const (
	RPM    = "rpm"
	Deb    = "deb"
	APK    = "apk"
	Pacman = "alpm"
)

// debRepack matches what Debian adds to the upstream version when it had to
// change the source archive, such as "+dfsg1" when it removed non-free files.
var debRepack = regexp.MustCompile(`[+~](?:dfsg|ds|repack|nmu)\d*(?:\.\d+)?$`)

// Upstream returns the version of the software itself, given the version of a
// package and one of the package managers above: without the epoch in front and
// the distribution's own revision behind, so "1:2.36.1+dfsg-1" is "2.36.1". For
// any other manager the version is returned as it is.
//
// Note: the result says nothing about fixes the distribution has added under
// the same upstream version. Callers have to tell the user so.
func Upstream(manager, v string) string {
	switch manager {
	case RPM, Deb, APK, Pacman:
	default:
		return v
	}
	if epoch, rest, found := strings.Cut(v, ":"); found && isNumber(epoch) {
		v = rest
	}
	// The last dash, because Debian allows more of them in the upstream part.
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	if manager == Deb {
		v = debRepack.ReplaceAllString(v, "")
	}
	return v
}

// splitEVR splits a package version into epoch, version and release. The epoch
// is "" when there is none, which counts as 0. ok is false for a malformed one.
func splitEVR(s string) (epoch, version, release string, ok bool) {
	version = s
	if e, rest, found := strings.Cut(s, ":"); found {
		if !isNumber(e) {
			return "", "", "", false
		}
		epoch, version = e, rest
	}
	if i := strings.LastIndex(version, "-"); i >= 0 {
		version, release = version[:i], version[i+1:]
	}
	return epoch, version, release, version != ""
}

// rpm compares versions as RPM does. When only one of the two has a release,
// that is left out, since the other may stand for any.
func rpm(a, b string) (int, bool) {
	ea, va, ra, okA := splitEVR(a)
	eb, vb, rb, okB := splitEVR(b)
	if !okA || !okB {
		return 0, false
	}
	order := cmp.Or(compareNumbers(ea, eb), rpmPart(va, vb))
	if order != 0 || ra == "" || rb == "" {
		return order, true
	}
	return rpmPart(ra, rb), true
}

// rpmPieces are what rpm compares. All other characters only separate them.
var rpmPieces = regexp.MustCompile(`~|\^|[0-9]+|[A-Za-z]+`)

// rpmPart compares two versions or two releases, piece by piece. See
// https://rpm-software-management.github.io/rpm/man/rpm-version.7.
func rpmPart(a, b string) int {
	pa, pb := rpmPieces.FindAllString(a, -1), rpmPieces.FindAllString(b, -1)
	for i := range max(len(pa), len(pb)) {
		x, y := at(pa, i, ""), at(pb, i, "")
		if x == y {
			continue
		}
		// The order of these cases is what makes them right: each takes for
		// granted that those above did not apply.
		switch {
		case x == "~": // a pre-release: below everything, even the end
			return -1
		case y == "~":
			return 1
		case x == "": // the end comes first...
			return -1
		case y == "":
			return 1
		case x == "^": // ...then a snapshot after the release, then more digits
			return -1
		case y == "^":
			return 1
		case isNumber(x) != isNumber(y): // numbers are above letters
			if isNumber(x) {
				return 1
			}
			return -1
		}
		order := strings.Compare(x, y)
		if isNumber(x) {
			order = compareNumbers(x, y)
		}
		if order != 0 {
			return order
		}
	}
	return 0
}

// dpkg compares versions as Debian's package manager does. See
// https://www.debian.org/doc/debian-policy/ch-controlfields.html#version.
func dpkg(a, b string) (int, bool) {
	ea, va, ra, okA := splitEVR(a)
	eb, vb, rb, okB := splitEVR(b)
	if !okA || !okB {
		return 0, false
	}
	return cmp.Or(compareNumbers(ea, eb), dpkgPart(va, vb), dpkgPart(ra, rb)), true
}

// dpkgPart compares two upstream versions or two revisions. They are read as
// text and number in turn, starting with a text that can be empty.
func dpkgPart(a, b string) int {
	for a != "" || b != "" {
		var textA, textB, numA, numB string
		textA, a = leadingText(a)
		textB, b = leadingText(b)
		// Compare the texts one character further than the shorter one goes,
		// since "~" is below the end of the text and all others are above it.
		for i := range max(len(textA), len(textB)) {
			if order := cmp.Compare(dpkgWeight(textA, i), dpkgWeight(textB, i)); order != 0 {
				return order
			}
		}
		numA, a = leadingNumber(a)
		numB, b = leadingNumber(b)
		if order := compareNumbers(numA, numB); order != 0 {
			return order
		}
	}
	return 0
}

// leadingText splits a text before its first digit.
func leadingText(s string) (text, rest string) {
	if i := strings.IndexAny(s, "0123456789"); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

// dpkgWeight returns where the i-th character of a text stands in dpkg's order:
// "~", then the end of the text, then letters, then everything else.
func dpkgWeight(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case c == '~':
		return -1
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return int(c)
	}
	return int(c) + 256 // above all letters
}
