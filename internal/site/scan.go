// Checking installed packages: turning what a package manager calls a package
// into the names and versions CVE records use, and checking those.

package site

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/cve-cat/cvecat-cli/internal/affected"
	"github.com/cve-cat/cvecat-cli/internal/inventory"
	"github.com/cve-cat/cvecat-cli/internal/version"
)

// PackageFinding is a vulnerability that names an installed package. Scripts
// depend on the names.
type PackageFinding struct {
	Package  string `json:"package"` // the source package, for a distribution's
	Version  string `json:"version"` // as the package manager writes it
	Compared string `json:"compared_version"`
	Manager  string `json:"manager"`
	// Installed has the packages built from this one, and Places the folders it
	// is in. Both are only filled where they say more than the fields above.
	Installed []string `json:"installed,omitempty"`
	Places    []string `json:"places,omitempty"`
	// Distro means that the version may hide fixes the distribution has added.
	Distro bool `json:"distro_package"`
	*Finding
}

// Software is one or several installed packages of one origin, which are
// checked together.
type Software struct {
	Manager   string
	Name      string
	Version   string
	Distro    bool
	Installed []inventory.Package
	purl      *affected.PURL // of a package from an SBOM; nil to look for the name
}

// Group joins the packages of a list that come from the same source package, or
// that are the same package in several places. Thirty packages built from one
// source would otherwise repeat each of its vulnerabilities thirty times.
func Group(list *inventory.List) []*Software {
	type key struct{ name, version string }
	groups := map[key]*Software{}
	var all []*Software
	for _, p := range list.Packages {
		k := key{p.Source, p.SourceVersion}
		if p.Source == "" { // npm and pip
			k = key{p.Name, p.Version}
		}
		g := groups[k]
		if g == nil {
			g = &Software{Manager: list.Manager, Name: k.name, Version: k.version, Distro: p.Distro}
			if purl, ok := affected.ParsePURL(p.PURL); ok {
				g.purl = &purl
			}
			groups[k] = g
			all = append(all, g)
		}
		g.Installed = append(g.Installed, p)
	}
	return all
}

// purlTypes has the package URL type of each package manager.
var purlTypes = map[string]string{
	inventory.Pacman: version.Pacman, inventory.Dpkg: version.Deb, inventory.RPM: version.RPM,
	inventory.APK: version.APK, inventory.NPM: "npm", inventory.Pip: "pypi",
}

// versionInName matches a version at the end of a package's name, as in
// "openssl-3", "postgresql-15" or "python3.12".
var versionInName = regexp.MustCompile(`^(.*[A-Za-z])-?(\d+(?:\.\d+)*)$`)

// kernelNumber matches the kernel's own version in that of a package, which
// can go on with ".arch1" and the like.
var kernelNumber = regexp.MustCompile(`^\d+(?:\.\d+)+(?:[.~-]?rc\d+)?`)

// Upstream returns the version that CVE records would use for a package.
func (s *Software) Upstream(p inventory.Package) string {
	v := p.Version
	if p.Name == s.Name && s.Version != "" {
		v = s.Version
	}
	v = version.Upstream(purlTypes[s.Manager], v)
	if affected.IsKernel(p.Name) && inventory.IsDistro(s.Manager) {
		if number := kernelNumber.FindString(v); number != "" {
			v = number
		}
	}
	return v
}

// CheckPackages returns the vulnerabilities that name the software, judged for
// its version, those ruled out included.
func (c *Checker) CheckPackages(s *Software) []*PackageFinding {
	// The names to look for, the likeliest first: that of the source, that
	// without a version in it, and those of the packages installed. A
	// vulnerability is judged for the first name that finds it.
	names := []inventory.Package{{Name: s.Name, Version: s.Version}}
	if inventory.IsDistro(s.Manager) {
		upstream := s.Upstream(names[0])
		// Only if it really is the version: "log4j2" and "lib2geom" are names.
		if m := versionInName.FindStringSubmatch(s.Name); m != nil && (upstream == m[2] || strings.HasPrefix(upstream, m[2]+".")) {
			names = append(names, inventory.Package{Name: m[1], Version: s.Version})
		}
		names = append(names, s.Installed...)
	}
	var found []*PackageFinding
	seen := map[string]bool{} // IDs
	tried := map[string]bool{}
	for _, name := range names {
		if tried[name.Name] {
			continue
		}
		tried[name.Name] = true
		product := affected.Product{Name: name.Name, Distro: inventory.IsDistro(s.Manager)}
		if s.purl != nil {
			product = affected.Product{PURL: s.purl}
		} else if purlTypes[s.Manager] != "" && !inventory.IsDistro(s.Manager) {
			// A package URL also says which ecosystem the name belongs to.
			p, ok := affected.ParsePURL("pkg:" + purlTypes[s.Manager] + "/" + strings.ReplaceAll(name.Name, "%", ""))
			if !ok {
				continue
			}
			product = affected.Product{PURL: &p}
		}
		compared := s.Upstream(name)
		for _, m := range c.index.Find(product) {
			if seen[m.Record.ID] {
				continue
			}
			seen[m.Record.ID] = true
			f := &PackageFinding{
				Package: s.Name, Version: s.Version, Compared: compared, Manager: s.Manager,
				Distro: s.Distro, Finding: c.finding(m, compared),
			}
			split := slices.ContainsFunc(s.Installed, func(p inventory.Package) bool { return p.Name != s.Name })
			for _, p := range s.Installed {
				if split && !slices.Contains(f.Installed, p.Name) {
					f.Installed = append(f.Installed, p.Name)
				}
				if p.Place != "" && !slices.Contains(f.Places, p.Place) {
					f.Places = append(f.Places, p.Place)
				}
			}
			found = append(found, f)
		}
	}
	return found
}

// SortPackageFindings orders findings by urgency, as Check does, then by package.
func SortPackageFindings(found []*PackageFinding) {
	slices.SortStableFunc(found, func(a, b *PackageFinding) int {
		return cmp.Or(moreUrgent(a.Finding, b.Finding), strings.Compare(a.Package, b.Package))
	})
}
