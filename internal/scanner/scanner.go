// Package scanner reads the reports of vulnerability scanners: Grype, Trivy,
// OSV-Scanner, Snyk, and SBOMs that have vulnerabilities in them. For any other
// file it finds the vulnerability IDs in the text.
//
// The formats are recognized by what is in them, not by the file's name. Only
// fields that say what was found are read: a description can mention other
// vulnerabilities.
package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/cve-cat/cvecat-cli/internal/inventory"
)

// Finding is one vulnerability that a scanner reports in one package.
type Finding struct {
	// IDs are the CVE and GHSA IDs the scanner gives. All can mean the same
	// vulnerability, or an advisory can cover several.
	IDs      []string
	Name     string // what the scanner calls it, which may be an ID of its own
	Package  string
	Version  string
	FixedIn  []string
	Severity string // in the scanner's words
	Target   string // the file, image or project it was found in
}

// Report is what one file says.
type Report struct {
	Format   string    // for people, such as "Grype"
	Findings []Finding // those that have a CVE or GHSA ID
	// WithoutID counts findings that have only an ID of the scanner's own or of
	// a distribution, which cannot be looked up.
	WithoutID int
	Notes     []string // what else the user should know
}

// ErrOnlyPackages means that a file is an SBOM that lists packages, but no
// vulnerabilities.
var ErrOnlyPackages = errors.New("an SBOM without vulnerabilities")

// anywhere matches CVE and GHSA IDs in running text.
var anywhere = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b`)

// ids returns the CVE and GHSA IDs among texts, each once and as cve.cat writes
// them.
func ids(texts ...string) []string {
	var found []string
	seen := map[string]bool{}
	for _, text := range texts {
		for _, id := range anywhere.FindAllString(text, -1) {
			if strings.EqualFold(id[:3], "CVE") {
				id = strings.ToUpper(id)
			} else {
				id = "GHSA" + strings.ToLower(id[4:])
			}
			if !seen[id] {
				seen[id] = true
				found = append(found, id)
			}
		}
	}
	return found
}

// add adds a finding if it has an ID, and counts it otherwise. texts are the
// fields that can hold one.
func (r *Report) add(f Finding, texts ...string) {
	if f.IDs = ids(texts...); len(f.IDs) == 0 {
		r.WithoutID++
		return
	}
	r.Findings = append(r.Findings, f)
}

// Parse reads a scanner's report. The error is ErrOnlyPackages for an SBOM that
// belongs elsewhere.
func Parse(data []byte) (*Report, error) {
	data = inventory.UTF8(data)
	// The keys at the top tell the formats apart. Go ignores their case when it
	// fills structs, so look at them in a map, which does not.
	var top map[string]json.RawMessage
	var list []map[string]json.RawMessage
	isObject := json.Unmarshal(data, &top) == nil && top != nil
	isList := json.Unmarshal(data, &list) == nil && len(list) > 0
	has := func(keys ...string) bool {
		for _, key := range keys {
			if _, ok := top[key]; !ok {
				return false
			}
		}
		return isObject
	}
	r := new(Report)
	var err error
	switch {
	case has("bomFormat"):
		if !has("vulnerabilities") {
			return nil, ErrOnlyPackages
		}
		r.Format, err = "CycloneDX", r.cycloneDX(data)
	case has("spdxVersion"):
		return nil, ErrOnlyPackages // the format has no place for them
	case has("matches") && (has("descriptor") || has("source")):
		r.Format, err = "Grype", r.grype(data)
	case has("SchemaVersion", "ArtifactName"), has("SchemaVersion", "Results"):
		r.Format, err = "Trivy", r.trivy(data)
	case has("results") && isOSV(top["results"]):
		r.Format, err = "OSV-Scanner", r.osv(data)
	case isSnyk(top):
		r.Format, err = "Snyk", r.snyk([]json.RawMessage{data})
	case isList && isSnyk(list[0]): // of "snyk test --all-projects"
		var projects []json.RawMessage
		json.Unmarshal(data, &projects) // cannot fail, as it was a list above
		r.Format, err = "Snyk", r.snyk(projects)
	default:
		r.Format = "text"
		if isObject || isList {
			r.Format = "JSON of an unknown kind"
			r.Notes = append(r.Notes, "every CVE and GHSA ID in it counts, also those only mentioned in descriptions")
		}
		// Nothing says which of the IDs belong together, so each is a finding.
		for _, id := range ids(string(data)) {
			r.Findings = append(r.Findings, Finding{IDs: []string{id}, Name: id})
		}
		// Anything can be read as text, so without an ID this was most likely the
		// wrong file, or an error message in place of a report.
		if len(r.Findings) == 0 {
			return nil, errors.New("no scanner's report that is known here, and there is no CVE or GHSA ID in it")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the %s report is not in the expected format: %w", r.Format, err)
	}
	return r, nil
}

// isOSV reports whether a list of results is that of OSV-Scanner. Other tools
// have a field of the same name. An empty one is fine: that is a clean report.
func isOSV(raw json.RawMessage) bool {
	var results []map[string]json.RawMessage
	if json.Unmarshal(raw, &results) != nil {
		return false
	}
	for _, r := range results {
		if _, ok := r["packages"]; !ok {
			return false
		}
	}
	return true
}

// isSnyk reports whether an object is a project in Snyk's report.
func isSnyk(project map[string]json.RawMessage) bool {
	_, ok := project["ok"]
	_, manager := project["packageManager"]
	_, found := project["vulnerabilities"]
	_, failed := project["error"]
	return ok && (manager || found || failed)
}

// cycloneDX reads the vulnerabilities of an SBOM.
func (r *Report) cycloneDX(data []byte) error {
	type part struct {
		Ref        string            `json:"bom-ref"`
		Name       string            `json:"name"`
		Version    string            `json:"version"`
		Components []json.RawMessage `json:"components"`
	}
	var doc struct {
		Components      []json.RawMessage `json:"components"`
		Vulnerabilities []struct {
			ID         string
			References []struct{ ID string }
			Ratings    []struct{ Severity string }
			Affects    []struct{ Ref string }
			Analysis   struct{ State string }
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	// Vulnerabilities name components by reference, at any depth.
	parts := map[string]part{}
	var walk func([]json.RawMessage) error
	walk = func(raw []json.RawMessage) error {
		for _, data := range raw {
			var p part
			if err := json.Unmarshal(data, &p); err != nil {
				return err
			}
			parts[p.Ref] = p
			if err := walk(p.Components); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(doc.Components); err != nil {
		return err
	}
	settled := 0
	for _, v := range doc.Vulnerabilities {
		// Somebody has looked at these already, and written down that they do
		// not matter here.
		switch v.Analysis.State {
		case "not_affected", "false_positive", "resolved", "resolved_with_pedigree":
			settled++
			continue
		}
		f := Finding{Name: v.ID}
		if len(v.Ratings) > 0 {
			f.Severity = v.Ratings[0].Severity
		}
		texts := []string{v.ID}
		for _, ref := range v.References {
			texts = append(texts, ref.ID)
		}
		if len(v.Affects) == 0 {
			r.add(f, texts...)
		}
		for _, a := range v.Affects {
			// An unknown reference is still worth showing for what it says.
			if p, ok := parts[a.Ref]; ok {
				f.Package, f.Version = p.Name, p.Version
			} else {
				f.Package, f.Version = a.Ref, ""
			}
			r.add(f, texts...)
		}
	}
	if settled > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d left out, as its analysis marks them as not affected, resolved or false", settled))
	}
	return nil
}

// grype reads the output of "grype -o json".
func (r *Report) grype(data []byte) error {
	var doc struct {
		Matches []struct {
			Vulnerability struct {
				ID, Severity string
				Fix          struct{ Versions []string }
			}
			RelatedVulnerabilities []struct{ ID string }
			Artifact               struct {
				Name, Version string
				Locations     []struct{ Path string }
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	for _, m := range doc.Matches {
		v := m.Vulnerability
		f := Finding{Name: v.ID, Package: m.Artifact.Name, Version: m.Artifact.Version, FixedIn: v.Fix.Versions, Severity: v.Severity}
		if len(m.Artifact.Locations) > 0 {
			f.Target = m.Artifact.Locations[0].Path
		}
		texts := []string{v.ID}
		for _, related := range m.RelatedVulnerabilities {
			texts = append(texts, related.ID)
		}
		r.add(f, texts...)
	}
	return nil
}

// trivy reads the output of "trivy --format json".
func (r *Report) trivy(data []byte) error {
	var doc struct {
		Results []struct {
			Target          string
			Vulnerabilities []struct {
				VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity string
				VendorIDs                                                          []string
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	for _, result := range doc.Results {
		for _, v := range result.Vulnerabilities {
			f := Finding{Name: v.VulnerabilityID, Package: v.PkgName, Version: v.InstalledVersion, Severity: v.Severity, Target: result.Target}
			for fixed := range strings.SplitSeq(v.FixedVersion, ",") {
				if fixed = strings.TrimSpace(fixed); fixed != "" {
					f.FixedIn = append(f.FixedIn, fixed)
				}
			}
			r.add(f, append([]string{v.VulnerabilityID}, v.VendorIDs...)...)
		}
	}
	return nil
}

// osv reads the output of "osv-scanner --format json".
func (r *Report) osv(data []byte) error {
	var doc struct {
		Results []struct {
			Source   struct{ Path string }
			Packages []struct {
				Package         struct{ Name, Version string }
				Vulnerabilities []struct {
					ID      string
					Aliases []string
				}
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	for _, result := range doc.Results {
		for _, p := range result.Packages {
			for _, v := range p.Vulnerabilities {
				f := Finding{Name: v.ID, Package: p.Package.Name, Version: p.Package.Version, Target: result.Source.Path}
				r.add(f, append([]string{v.ID}, v.Aliases...)...)
			}
		}
	}
	return nil
}

// snyk reads the output of "snyk test --json": one project, or several with
// --all-projects.
func (r *Report) snyk(projects []json.RawMessage) error {
	for _, data := range projects {
		var project struct {
			ProjectName, DisplayTargetFile string
			Error                          json.RawMessage // a text, or an object in some versions
			Vulnerabilities                []struct {
				ID, PackageName, ModuleName, Version, Severity string
				FixedIn                                        []string
				Identifiers                                    struct{ CVE, GHSA []string }
			}
		}
		if err := json.Unmarshal(data, &project); err != nil {
			return err
		}
		target := project.ProjectName
		if target == "" {
			target = project.DisplayTargetFile
		}
		// A project that failed has no findings either, and must not pass for a
		// clean one.
		if len(project.Error) > 0 {
			r.Notes = append(r.Notes, fmt.Sprintf("Snyk reported an error for %q: %s", target, project.Error))
		}
		for _, v := range project.Vulnerabilities {
			f := Finding{Name: v.ID, Package: v.PackageName, Version: v.Version, FixedIn: v.FixedIn, Severity: v.Severity, Target: target}
			if f.Package == "" {
				f.Package = v.ModuleName
			}
			r.add(f, append(append([]string{v.ID}, v.Identifiers.CVE...), v.Identifiers.GHSA...)...)
		}
	}
	return nil
}
