// Reading software bills of materials (SBOMs): lists of what is in an image or
// a program, made by a build tool or by Syft, Trivy and the like. Both common
// formats are read, as JSON: CycloneDX (https://cyclonedx.org) and SPDX 2
// (https://spdx.dev).

package inventory

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/cve-cat/cvecat-cli/internal/affected"
)

// purlManagers has the package manager for those package URL types that have
// one here. The packages of others keep the type in its place, such as "maven".
var purlManagers = map[string]string{
	"alpm": Pacman, "deb": Dpkg, "rpm": RPM, "apk": APK, "npm": NPM, "pypi": Pip,
}

// unnamed stands in place of a package manager for components without a package
// URL, of which only a name is known.
const unnamed = "generic"

// component is one entry of an SBOM, in what both formats have in common.
type component struct{ name, version, purl string }

// ErrNotSBOM means that a file is in neither format.
var ErrNotSBOM = errors.New("not an SBOM in the JSON form of CycloneDX or SPDX 2")

// ParseSBOM reads an SBOM and returns its packages as one list for each
// package manager or ecosystem. place says where it came from.
func ParseSBOM(data []byte, place string) ([]*List, error) {
	data = UTF8(data)
	var head struct {
		Format string `json:"bomFormat"`
		SPDX   string `json:"spdxVersion"`
	}
	if json.Unmarshal(data, &head) != nil {
		return nil, ErrNotSBOM
	}
	var parts []component
	var err error
	switch {
	case strings.EqualFold(head.Format, "CycloneDX"):
		parts, err = cycloneDX(data)
	case head.SPDX != "":
		parts, err = spdx(data)
	default:
		return nil, ErrNotSBOM
	}
	if err != nil {
		return nil, err
	}

	lists := map[string]*List{}
	unversioned := 0
	for _, c := range parts {
		purl, ok := affected.ParsePURL(c.purl)
		if c.version == "" {
			c.version = purl.Version
		}
		// Without a version there is nothing to compare. Most of these are the
		// files and folders that some tools list too.
		if c.name == "" || c.version == "" {
			unversioned++
			continue
		}
		manager := unnamed
		if ok {
			if manager = purlManagers[purl.Type]; manager == "" {
				manager = purl.Type
			}
		}
		list := lists[manager]
		if list == nil {
			list = &List{Manager: manager, Place: place}
			lists[manager] = list
		}
		switch {
		case IsDistro(manager):
			// CVE records know the source package, if the tool noted it.
			source, version, _ := strings.Cut(purl.Upstream, "@")
			if c.name == rpmKey {
				continue
			}
			// Syft gives the file name of rpm's, "openssl-3.0.7-27.el9.src.rpm".
			if file, ok := strings.CutSuffix(source, ".src.rpm"); ok {
				source, _ = cutNVR(file)
			}
			list.add(c.name, c.version, source, version)
		case manager == NPM && purl.Namespace != "":
			// Some tools keep the scope apart, and the name alone is that of
			// another package.
			list.Packages = append(list.Packages, Package{Name: purl.Namespace + "/" + purl.Name, Version: c.version})
		case purlManagers[purl.Type] != "" || !ok:
			list.Packages = append(list.Packages, Package{Name: c.name, Version: c.version})
		default:
			// The whole name, since many share the last part of it, such as
			// "core". Maven writes "group:artifact", others use a slash.
			name := purl.Name
			if purl.Namespace != "" && manager == "maven" {
				name = purl.Namespace + ":" + name
			} else if purl.Namespace != "" {
				name = purl.Namespace + "/" + name
			}
			list.Packages = append(list.Packages, Package{Name: name, Version: c.version, PURL: c.purl})
		}
	}
	var all []*List
	for _, list := range lists {
		sortPackages(list.Packages)
		// The same package can be listed for every folder it was found in.
		list.Packages = slices.Compact(list.Packages)
		all = append(all, list)
	}
	if len(all) == 0 {
		return nil, errors.New("the SBOM lists no packages with a version")
	}
	slices.SortFunc(all, func(a, b *List) int { return strings.Compare(a.Manager, b.Manager) })
	if unversioned > 0 {
		all[0].Notes = append(all[0].Notes, plural(unversioned)+" of the SBOM without a version not checked")
	}
	return all, nil
}

// plural returns "1 entry", "2 entries" and so on.
func plural(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return strconv.Itoa(n) + " entries"
}

// cycloneComponent is a component of CycloneDX, which can have others in it.
type cycloneComponent struct {
	Type       string             `json:"type"`
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	PURL       string             `json:"purl"`
	Components []cycloneComponent `json:"components"`
}

// cycloneDX returns the components of a CycloneDX document, nested ones
// included. The software that the document is about is not one of them.
func cycloneDX(data []byte) ([]component, error) {
	var doc struct {
		Components []cycloneComponent `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var all []component
	var walk func([]cycloneComponent)
	walk = func(parts []cycloneComponent) {
		for _, c := range parts {
			// Files are no packages. The operating system's name and version
			// say nothing about a package either.
			if c.Type != "file" && c.Type != "operating-system" {
				all = append(all, component{c.Name, c.Version, c.PURL})
			}
			walk(c.Components)
		}
	}
	walk(doc.Components)
	return all, nil
}

// spdx returns the packages of an SPDX 2 document, without the software that
// the document is about.
func spdx(data []byte) ([]component, error) {
	var doc struct {
		Describes []string `json:"documentDescribes"`
		Packages  []struct {
			ID      string `json:"SPDXID"`
			Name    string `json:"name"`
			Version string `json:"versionInfo"`
			Refs    []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			Type string `json:"relationshipType"`
			To   string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	// The subject is named in one place or the other.
	subjects := doc.Describes
	for _, r := range doc.Relationships {
		if r.Type == "DESCRIBES" {
			subjects = append(subjects, r.To)
		}
	}
	var all []component
	for _, p := range doc.Packages {
		c := component{name: p.Name, version: p.Version}
		if c.version == "NOASSERTION" || c.version == "NONE" { // SPDX's words for "unknown"
			c.version = ""
		}
		for _, ref := range p.Refs {
			if ref.Type == "purl" {
				c.purl = ref.Locator
				break
			}
		}
		if c.purl == "" && slices.Contains(subjects, p.ID) {
			continue
		}
		all = append(all, c)
	}
	return all, nil
}
