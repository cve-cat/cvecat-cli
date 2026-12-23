// Package URLs, which name a package and its ecosystem in one text, such as
// "pkg:pypi/django@4.2.1". SBOMs and scanners identify packages by them. See
// https://github.com/package-url/purl-spec.

package affected

import (
	"net/url"
	"regexp"
	"strings"
)

// PURL is a package URL without its subpath and nearly all of its qualifiers,
// which no source uses to say what is affected.
type PURL struct {
	Type      string // the kind of package, in lower case, such as "npm"
	Namespace string // depends on the type: npm's scope, Maven's group, a distribution
	Name      string
	Version   string // "" if there is none
	// Upstream is the source package of a distribution's package, as SBOM tools
	// such as Syft note it: "openssl", or "openssl@3.0.2-1" with a version.
	Upstream string
}

// ecosystems has OSV's names for package URL types, to compare with
// Entry.Ecosystem.
var ecosystems = map[string]string{
	"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
	"nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub", "githubactions": "GitHub Actions",
	"swift": "SwiftURL",
}

// distroTypes are the package URL types of Linux distributions.
var distroTypes = map[string]bool{"deb": true, "rpm": true, "apk": true, "alpm": true}

// ofLanguage reports whether an entry is for a package of one of the ecosystems
// above. CVE records name them by a URL, if at all, which does not count: it
// can be that of any download page.
func (e *Entry) ofLanguage() bool {
	have, _, _ := strings.Cut(e.Ecosystem, ":") // there can be more behind it
	for _, name := range ecosystems {
		if strings.EqualFold(have, name) {
			return true
		}
	}
	return false
}

// ParsePURL reads a package URL. ok is false when s is not one.
func ParsePURL(s string) (p PURL, ok bool) {
	const scheme = "pkg:"
	if len(s) < len(scheme) || !strings.EqualFold(s[:len(scheme)], scheme) {
		return PURL{}, false
	}
	s = strings.TrimLeft(s[len(scheme):], "/")
	s, _, _ = strings.Cut(s, "#")
	s, qualifiers, _ := strings.Cut(s, "?")
	if values, err := url.ParseQuery(qualifiers); err == nil { // qualifiers are written like a URL's
		p.Upstream = values.Get("upstream")
	}
	// The last "@", because an npm scope can have one that is not encoded. One
	// in front of a "/" belongs to such a scope, not to a version.
	if i := strings.LastIndex(s, "@"); i > strings.LastIndex(s, "/") {
		v, err := url.PathUnescape(s[i+1:])
		if err != nil {
			return PURL{}, false
		}
		s, p.Version = s[:i], v
	}
	var parts []string
	for part := range strings.SplitSeq(s, "/") {
		part, err := url.PathUnescape(part)
		if err != nil {
			return PURL{}, false
		}
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) < 2 {
		return PURL{}, false
	}
	last := len(parts) - 1
	p.Type, p.Name = strings.ToLower(parts[0]), parts[last]
	p.Namespace = strings.Join(parts[1:last], "/")
	return p, true
}

// pypiSeparators matches what Python treats as the same in package names.
var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// key returns a text that is the same for two package URLs of one package,
// whatever their versions.
func (p PURL) key() string {
	name := strings.ToLower(p.Name)
	if p.Type == "pypi" {
		name = pypiSeparators.ReplaceAllString(name, "-")
	}
	return p.Type + "/" + strings.ToLower(p.Namespace) + "/" + name
}
