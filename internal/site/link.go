// Telling links to exploit code from other links. The rules are the same as in
// cve.cat's MCP server, so that the two agree on what to leave out.

package site

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Where exploit code is usually found.
var (
	// Sites that mostly publish exploits, and GitHub's hosts for loose files.
	// Their subdomains count too.
	exploitHosts = []string{
		"exploit-db.com", "packetstormsecurity.com", "packetstormsecurity.org", "packetstorm.news",
		"0day.today", "sploitus.com", "seebug.org", "vulhub.org",
		"gist.github.com", "gist.githubusercontent.com", "raw.githubusercontent.com",
	}
	// Sites that host all kinds of code, where the page decides.
	codeHosts = []string{"github.com", "gitlab.com", "gitee.com", "bitbucket.org", "codeberg.org"}
	// On code hosts, advisories, fixes and releases are fine. A bare
	// repository named by a CVE record is often proof-of-concept code.
	codePages = regexp.MustCompile(`(?i)/(?:-/)?(?:advisories|security|commits?|pulls?|merge_requests|` +
		`releases|compare|issues|tags)(?:/|$)`)
)

// ExploitLink reports whether a reference looks like exploit or
// proof-of-concept code, which this program counts but does not link. tags are
// those the CVE record gives the link, if any. In doubt it says yes: a link
// too few does less harm.
func ExploitLink(link string, tags []string) bool {
	// Whoever wrote the record has said so. Case is ignored, to be safe.
	if slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, "exploit") }) {
		return true
	}
	u, err := url.Parse(link)
	// Not a web address, so not something to print as a link at all.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return true
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	// Compare whole names: "notsploitus.com" is another site.
	for _, h := range exploitHosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	// Rapid7's site is fine except for its Metasploit module pages.
	if host == "rapid7.com" && strings.HasPrefix(strings.ToLower(u.Path), "/db/modules") {
		return true
	}
	return slices.Contains(codeHosts, host) && !codePages.MatchString(u.Path)
}
