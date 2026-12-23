// Reading package changelogs. Distributions put fixes into old versions, and
// their changelogs usually name the vulnerabilities fixed that way.

package inventory

import (
	"compress/gzip"
	"io"
	"os"
	"regexp"
	"strings"
)

// cveID matches CVE IDs in running text.
var cveID = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// Named returns the CVE IDs that a package's changelog names. It is empty where
// there is no changelog, which is common: slim images leave them out, and
// pacman and apk have none.
//
// Note: a changelog can also name a vulnerability for another reason, such as
// taking a fix back. That is rare, but callers have to say what this is based on.
func (h *Host) Named(manager string, p Package) map[string]bool {
	ids := map[string]bool{}
	collect := func(text []byte) {
		for _, id := range cveID.FindAll(text, -1) {
			ids[string(id)] = true
		}
	}
	switch manager {
	case RPM:
		// With the version, as several kernels can be installed at once. The epoch
		// is not part of such a name.
		version := p.Version
		if _, rest, found := strings.Cut(version, ":"); found {
			version = rest
		}
		if out, err := h.Run("rpm", "-q", "--changelog", p.Name+"-"+version); err == nil {
			collect(out)
		}
	case Dpkg:
		// The second name is that of packages which only exist in Debian. For all
		// others it is the software's own changelog, which does no harm.
		for _, name := range []string{"changelog.Debian.gz", "changelog.gz"} {
			f, err := os.Open(h.path("/usr/share/doc/" + p.Name + "/" + name))
			if err != nil {
				continue
			}
			if z, err := gzip.NewReader(f); err == nil {
				text, _ := io.ReadAll(z) // what was read before an error still counts
				collect(text)
			}
			f.Close()
		}
	}
	return ids
}
