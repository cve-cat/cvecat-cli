// The triage command: which findings of a vulnerability scanner matter first?
// The scanner package reads the reports, and this file looks the findings up in
// cve.cat's lists and prints those that pass.

package cli

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/scanner"
	"github.com/cve-cat/cvecat-cli/internal/site"
)

// triageAbout is the text of "cvecat triage -h" between the usage line and the
// flags.
const triageAbout = `Read a scanner's report, and show which of its findings are being exploited now
or are in CISA KEV: those to fix first. - reads standard input.

Reports of Grype, Trivy, OSV-Scanner and Snyk are read as JSON, and so are the
vulnerabilities in a CycloneDX SBOM. In any other file, every CVE and GHSA ID
counts. For an SBOM that only lists packages, use cvecat scan --sbom, or better,
run a scanner on it first: scanners know more vulnerabilities by package.

--label, --exploited, --kev and --rating replace the usual choice; all given must
hold. --all lists every finding that cve.cat has a signal for. The others are
only counted: nothing is known about their exploitation, which does not make
them harmless.

Examples:
  grype debian:12 -o json | cvecat triage -
  trivy image --format json debian:12 | cvecat triage -
  cvecat triage trivy.json osv.json --fail
  cvecat triage ids.txt --all --format csv > triage.csv`

// triageResult is a vulnerability that a scanner found in one package. Scripts
// depend on the names.
type triageResult struct {
	site.Facts
	Package  string   `json:"package,omitempty"`
	Version  string   `json:"version,omitempty"`
	Target   string   `json:"target,omitempty"` // the file, image or project, as the scanner names it
	Scanner  string   `json:"scanner"`
	Reported string   `json:"reported_as"` // the scanner's own ID for it
	Severity string   `json:"scanner_severity,omitempty"`
	FixedIn  []string `json:"scanner_fixed_in,omitempty"`
	File     string   `json:"file"`
}

// triageFile is one input, and how reading it went.
type triageFile struct {
	File      string   `json:"file"`
	Format    string   `json:"format,omitempty"`
	Findings  int      `json:"findings"`
	WithoutID int      `json:"without_cve_or_ghsa_id"`
	Notes     []string `json:"notes,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// triageReport is the answer in the form --format json writes.
type triageReport struct {
	Files []*triageFile `json:"files"`
	Built time.Time     `json:"generated_at"`
	// The findings that are not listed: with a signal, but not for the
	// filters; and without one. OnlyGHSA counts those of the latter that have
	// no CVE ID, so cve.cat may know them by another name.
	Filtered int            `json:"left_out_by_filters"`
	NoSignal int            `json:"without_signal"`
	OnlyGHSA int            `json:"without_signal_ghsa_only"`
	Total    int            `json:"total"` // before the limit
	Results  []triageResult `json:"results"`
}

// triage runs the triage command with the arguments after its name, and returns
// the exit code.
func (a *app) triage(args []string) int {
	fs := a.flags("triage FILE... [flags]", triageAbout)
	out := formatFlag(fs, "text", "json", "csv", "ids")
	var minLabel, minRating string
	levelFlag(fs, &minLabel, "label", "risk `label` Reported, Confirmed, Active or Widespread, or above", site.Labels)
	exploited := fs.Bool("exploited", false, "exploitation is going on now: --label Active")
	kev := fs.Bool("kev", false, "listed in CISA KEV")
	levelFlag(fs, &minRating, "rating", "cve.cat rating of this `LEVEL` or above", site.Levels)
	all := fs.Bool("all", false, "list every finding that cve.cat has a signal for")
	fail := fs.Bool("fail", false, "exit with code 1 if anything is listed")
	limit := limitFlag(fs)
	paths, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(paths) == 0 {
		return a.usageError("triage needs a scanner's report; - reads standard input")
	}
	for i, path := range paths {
		if slices.Contains(paths[:i], path) { // standard input has nothing left the second time
			return a.usageError("%s is given twice", inputName(path))
		}
	}
	if *exploited {
		minLabel = atLeastActive(minLabel)
	}
	filtered := minLabel != "" || minRating != "" || *kev
	if *all && filtered {
		return a.usageError("--all cannot go with a filter")
	}
	// Decides whether to list a vulnerability that has a signal.
	passes := func(f *site.Facts) bool {
		if *all {
			return true
		}
		if !filtered {
			return f.Pressing()
		}
		return f.Passes(*kev, minLabel) && slices.Index(site.Levels, f.Rating) >= slices.Index(site.Levels, minRating)
	}

	// Read everything before asking cve.cat: mistakes show up at once.
	report := &triageReport{Results: []triageResult{}}
	read := map[*triageFile]*scanner.Report{}
	for _, path := range paths {
		file := &triageFile{File: inputName(path)}
		report.Files = append(report.Files, file)
		data, err := a.readInput(path)
		var r *scanner.Report
		if err == nil {
			r, err = scanner.Parse(data)
		}
		if errors.Is(err, scanner.ErrOnlyPackages) {
			err = fmt.Errorf("%w; cvecat scan --sbom %s checks its packages", err, path)
		}
		if err != nil {
			file.Error = err.Error()
			a.log("%s could not be read: %v", file.File, err)
			continue
		}
		file.Format, file.Notes, file.WithoutID = r.Format, r.Notes, r.WithoutID
		for _, note := range r.Notes {
			a.log("%s: %s", file.File, note)
		}
		read[file] = r
	}
	if len(read) == 0 {
		return exitFailure
	}
	checker, err := a.connect().Checker()
	if err != nil {
		return a.failed(err)
	}
	report.Built = checker.Built

	// Look up every finding, and sort it into those to list and those to count.
	for _, file := range report.Files {
		r := read[file]
		if r == nil {
			continue
		}
		seen := map[string]bool{}
		for _, f := range r.Findings {
			// Snyk repeats a finding for every way that leads to the package.
			key := strings.Join([]string{f.Name, f.Package, f.Version, f.Target}, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			file.Findings++
			listed, signal := false, false
			var done []string // two IDs can lead to the same record
			for _, id := range f.IDs {
				facts, known := checker.Facts(id)
				if !known || slices.Contains(done, facts.ID) {
					continue
				}
				done = append(done, facts.ID)
				signal = true
				if passes(&facts) {
					listed = true
					report.Results = append(report.Results, triageResult{Facts: facts, Package: f.Package, Version: f.Version,
						Target: f.Target, Scanner: r.Format, Reported: f.Name, Severity: f.Severity, FixedIn: f.FixedIn, File: file.File})
				}
			}
			switch {
			case listed:
			case signal:
				report.Filtered++
			default:
				report.NoSignal++
				if !slices.ContainsFunc(f.IDs, func(id string) bool { return strings.HasPrefix(id, "CVE-") }) {
					report.OnlyGHSA++
				}
			}
		}
	}
	slices.SortStableFunc(report.Results, func(a, b triageResult) int {
		return cmp.Or(site.MoreUrgent(&a.Facts, &b.Facts), strings.Compare(a.Package, b.Package))
	})
	report.Total = len(report.Results)
	report.Results = limited(report.Results, *limit, out.value)

	switch out.value {
	case "json":
		writeJSON(a.stdout, report)
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write(append([]string{"package", "version", "target", "scanner", "reported_as", "scanner_severity", "scanner_fixed_in", "file"}, factColumns...))
		for _, r := range report.Results {
			row := []string{r.Package, r.Version, r.Target, r.Scanner, r.Reported, r.Severity, strings.Join(r.FixedIn, ";"), r.File}
			for i := range row {
				row[i] = cell(row[i])
			}
			w.Write(append(row, factRow(&r.Facts)...))
		}
		w.Flush()
	case "ids":
		var done []string
		for _, r := range report.Results {
			if !slices.Contains(done, r.ID) {
				done = append(done, r.ID)
				fmt.Fprintln(a.stdout, clean(r.ID))
			}
		}
	default:
		report.write(a.stdout, filtered || *all)
	}
	// As in scan: a match is certain, whatever else could not be read.
	switch {
	case *fail && report.Total > 0:
		return exitMatch
	case len(read) < len(paths):
		return exitFailure
	}
	return exitOK
}

// write prints the report to w as text: one entry per vulnerability with the
// packages it is in, then what was read and left out. chosen says that the user
// had a say in what is listed.
func (r *triageReport) write(w io.Writer, chosen bool) {
	groups := map[string][]triageResult{}
	var order []string // the results are in order of urgency already
	for _, f := range r.Results {
		if groups[f.ID] == nil {
			order = append(order, f.ID)
		}
		groups[f.ID] = append(groups[f.ID], f)
	}
	if len(order) > 0 {
		writeFactsHeading(w)
	}
	for _, id := range order {
		found := groups[id]
		writeFactsLine(w, &found[0].Facts)
		if found[0].Headline != "" {
			wrap(w, "    ", found[0].Headline)
		}
		for i, f := range found {
			if i == maxStatements {
				wrap(w, "    - ", fmt.Sprintf("and %d more; CSV and JSON have all", len(found)-i))
				break
			}
			text := strings.TrimSpace(f.Package + " " + f.Version)
			if text == "" {
				continue // a list of IDs has no more to say
			}
			if f.Target != "" {
				text += " in " + f.Target
			}
			if len(f.FixedIn) > 0 {
				text += "; fixed in " + strings.Join(f.FixedIn, ", ") + " per " + f.Scanner
			}
			wrap(w, "    - ", text)
		}
	}
	if len(order) > 0 {
		fmt.Fprintln(w)
	}
	what := " exploited now or in CISA KEV."
	if chosen {
		what = " listed."
	}
	fmt.Fprintf(w, "%s%s\n", plural(r.Total, "finding"), what)
	if len(r.Results) < r.Total {
		fmt.Fprintf(w, "Showing %d; --limit 0 shows all.\n", len(r.Results))
	}
	leftOut(w, []reason{{r.Filtered, "with another signal, such as a raised risk score"}}, "--all lists them.")
	if r.NoSignal > 0 {
		text := fmt.Sprintf("%d without a signal: cve.cat knows of no exploitation, which does not make them harmless.", r.NoSignal)
		if r.OnlyGHSA > 0 {
			text += fmt.Sprintf(" Of these, %d with only a GHSA ID, which cve.cat may know by a CVE ID.", r.OnlyGHSA)
		}
		wrap(w, "", text)
	}
	heading(w, "Read")
	for _, f := range r.Files {
		if f.Error != "" {
			wrap(w, "  ", f.File+": NOT READ: "+f.Error)
			continue
		}
		text := fmt.Sprintf("%s: %s, %s", f.File, f.Format, plural(f.Findings, "finding"))
		if f.WithoutID > 0 {
			text += fmt.Sprintf("; %d more without a CVE or GHSA ID, so not looked up", f.WithoutID)
		}
		wrap(w, "  ", text)
		for _, note := range f.Notes {
			wrap(w, "    ", note)
		}
	}
	fmt.Fprintf(w, "\nData built %s.\n", stamp(r.Built))
}
