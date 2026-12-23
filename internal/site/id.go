// Recognizing vulnerability IDs, and writing them the way cve.cat does. The ID
// becomes part of a URL, so nothing gets through here that could change which
// path is asked for.

package site

import (
	"regexp"
	"strings"
)

// The forms of ID that are accepted.
var (
	// A CVE ID as people write it: "CVE-2021-44228", "cve 2021 44228",
	// "2021-44228". The search box on cve.cat takes the same forms.
	looseCVE = regexp.MustCompile(`(?i)^(?:CVE)?[\s_-]*(\d{4})[\s_-]+(\d{4,})$`)
	// A GitHub advisory ID. GitHub only uses these letters and digits, which
	// are hard to mix up.
	ghsa = regexp.MustCompile(`(?i)^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	// The shape of every ID cve.cat has a page for.
	anyID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9._:]+)+$`)
)

// NormalizeID returns a vulnerability ID as cve.cat writes it, given one as
// people do. ok is false when s is not an ID.
func NormalizeID(s string) (id string, ok bool) {
	s = strings.TrimSpace(s)
	if len(s) > 64 { // longer than any real ID
		return "", false
	}
	if m := looseCVE.FindStringSubmatch(s); m != nil {
		return "CVE-" + m[1] + "-" + m[2], true
	}
	if ghsa.MatchString(s) {
		return "GHSA" + strings.ToLower(s[4:]), true // the case GitHub and cve.cat use
	}
	// Catch typing mistakes here. The general pattern below would let
	// "CVE-2024-1" through, and cost a request that finds nothing.
	upper := strings.ToUpper(s)
	if strings.HasPrefix(upper, "CVE") || strings.HasPrefix(upper, "GHSA") {
		return "", false // meant as one of those, but malformed
	}
	// ".." would step up a folder in the URL.
	return s, anyID.MatchString(s) && !strings.Contains(s, "..")
}
