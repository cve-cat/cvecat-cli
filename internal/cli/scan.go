// The scan command: which installed packages are affected by anything cve.cat
// has a signal for? The inventory package reads what is installed, and the site
// package matches it. This file decides what to read and what to report.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/affected"
	"github.com/cve-cat/cvecat-cli/internal/inventory"
	"github.com/cve-cat/cvecat-cli/internal/site"
)

// scanAbout is the text of "cvecat scan -h" between the usage line and the
// flags.
const scanAbout = `Check the packages installed on this machine, or in this container. Without a
MANAGER, all that are in use are read: pacman, dpkg (or apt), rpm (or dnf), apk,
npm and pip.

npm and pip read the project in the current folder: package-lock.json, and a
virtual environment or requirements.txt. Without one, or with --global, they read
what is installed for the whole system.

Only vulnerabilities with a signal are checked, and only packages the sources
name recognizably. No finding is NOT an all-clear. For npm, pip and the other
languages in an SBOM, a scanner's report and cvecat triage can find more.

Listed is what a source states to be affected. Where the version cannot be
compared, findings are only counted; --unknown lists them.

Examples:
  cvecat scan
  cvecat scan npm pip --dir ~/project
  cvecat scan --exploited --fail
  cvecat scan --format csv > scan.csv
  ssh server dpkg -l | cvecat scan dpkg --stdin
  cvecat scan --sbom image.cdx.json`

// scanReport is the answer in the form --format json writes. Scripts depend on
// its names.
type scanReport struct {
	System  string        `json:"system,omitempty"` // "" for a list from elsewhere
	Sources []*scanSource `json:"sources"`
	Records int           `json:"records"` // vulnerabilities with a signal, all that is checked
	Built   time.Time     `json:"generated_at"`
	Left    scanLeft      `json:"left_out"`
	// NoChangelog has the distribution packages with listed findings that had no
	// changelog to read, so fixes already in them could not be recognized.
	NoChangelog []string               `json:"no_changelog,omitempty"`
	Total       int                    `json:"total"` // before the limit
	Results     []*site.PackageFinding `json:"results"`
}

// scanSource is one package manager, and how reading it went.
type scanSource struct {
	Manager  string   `json:"manager"`
	Place    string   `json:"place,omitempty"`
	Packages int      `json:"packages"`
	Notes    []string `json:"notes,omitempty"`
	Error    string   `json:"error,omitempty"` // it is in use, but could not be read
}

// scanLeft counts the findings that are not listed, by the reason. Each is
// counted once, for the first reason that applies.
type scanLeft struct {
	Filtered int `json:"by_filters"`
	// Those that somebody would have to look at, and how many of them are
	// exploited now or in CISA KEV.
	Unknown         int `json:"unknown"`
	UnknownPressing int `json:"unknown_exploited_or_kev"`
	Named           int `json:"named_in_changelog"`
	NotListed       int `json:"not_in_listed_ranges"`
	NotAffected     int `json:"unaffected_per_source"`
}

// scan runs the scan command with the arguments after its name, and returns the
// exit code.
func (a *app) scan(args []string) int {
	fs := a.flags("scan [MANAGER...] [flags]", scanAbout)
	out := formatFlag(fs, "text", "json", "csv", "ids")
	dir := fs.String("dir", ".", "the project `folder` for npm and pip")
	global := fs.Bool("global", false, "npm and pip: what is installed for the whole system, not the project")
	stdin := fs.Bool("stdin", false, "read a package list from standard input, as the one MANAGER given prints it")
	sbom := fs.String("sbom", "", "check the packages in this SBOM `file` (CycloneDX or SPDX, as JSON; - for standard input), not this machine")
	var minLabel string
	levelFlag(fs, &minLabel, "label", "risk `label` Reported, Confirmed, Active or Widespread, or above", site.Labels)
	exploited := fs.Bool("exploited", false, "exploitation is going on now: --label Active")
	kev := fs.Bool("kev", false, "listed in CISA KEV")
	unknown := fs.Bool("unknown", false, "also list findings to check by hand, whose versions cannot be compared or are not stated")
	all := fs.Bool("all", false, "list everything that names a package, also what its version is outside of")
	fail := failFlag(fs)
	limit := limitFlag(fs)

	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	var managers []string
	for _, name := range args {
		m := inventory.Manager(name)
		if m == "" {
			return a.usageError("%q is not a package manager cvecat can read: %s", name, strings.Join(inventory.Managers, ", "))
		}
		if !slices.Contains(managers, m) {
			managers = append(managers, m)
		}
	}
	if *stdin && len(managers) != 1 {
		return a.usageError("--stdin needs the one package manager that the list is from, as in: cvecat scan dpkg --stdin")
	}
	if *sbom != "" && (*stdin || *global || *dir != "." || len(managers) > 0) {
		return a.usageError("--sbom checks all of the file and nothing else; leave out MANAGER, --stdin, --dir and --global")
	}
	if info, err := os.Stat(*dir); err != nil || !info.IsDir() {
		return a.usageError("--dir %q is not a folder", *dir)
	}
	if *exploited {
		minLabel = atLeastActive(minLabel)
	}

	// Read the packages before asking cve.cat: mistakes show up at once.
	var lists []*inventory.List
	report := &scanReport{Sources: []*scanSource{}, Results: []*site.PackageFinding{}}
	host := a.host
	if *sbom != "" {
		data, err := a.readInput(*sbom)
		if err != nil {
			return a.failed(err)
		}
		lists, err = inventory.ParseSBOM(data, inputName(*sbom))
		if errors.Is(err, inventory.ErrNotSBOM) {
			a.log("%s: %v; for a scanner's report, use cvecat triage", inputName(*sbom), err)
			return exitFailure
		}
		if err != nil {
			return a.failed(fmt.Errorf("%s: %w", inputName(*sbom), err))
		}
		for _, list := range lists {
			report.add(list)
		}
		host = nil // as below
	} else if *stdin {
		data, err := io.ReadAll(a.stdin)
		if err != nil {
			return a.failed(err)
		}
		list, err := inventory.Parse(managers[0], data)
		if err != nil {
			return a.failed(fmt.Errorf("standard input: %w", err))
		}
		lists = append(lists, list)
		report.add(list)
		host = nil // its changelogs are not those of the list
	} else {
		if host == nil {
			host = inventory.ThisHost(*dir, *global)
		} else {
			host.Dir, host.Global = *dir, *global
		}
		report.System = host.System()
		lists = report.read(host, managers)
	}
	// Problems also go to stderr, for the formats that have no place for them.
	incomplete := false
	for _, s := range report.Sources {
		if s.Error != "" {
			incomplete = true
			a.log("%s could not be read: %s", s.Manager, s.Error)
		}
		for _, note := range s.Notes {
			a.log("%s: %s", s.Manager, note)
		}
	}
	if len(lists) == 0 {
		if !incomplete {
			a.log("found no packages of any of these: %s", strings.Join(inventory.Managers, ", "))
		}
		return exitFailure
	}

	checker, err := a.connect().Checker()
	if err != nil {
		return a.failed(err)
	}
	report.Records, report.Built = checker.Records, checker.Built
	matched := false // something is listed that is not ruled out
	// Sort every finding of every package into those to list and those to count.
	for _, list := range lists {
		for _, software := range site.Group(list) {
			found := checker.CheckPackages(software)
			haveChangelog := applyChangelogs(host, software, found)
			doubtful := false // something is listed that a changelog could rule out
			for _, f := range found {
				switch {
				case !f.Passes(*kev, minLabel):
					report.Left.Filtered++
				case !*all && f.Status.RuledOut(), !*all && !*unknown && f.Status != affected.IsAffected:
					report.Left.count(f)
				default:
					report.Results = append(report.Results, f)
					doubtful = doubtful || !f.Status.RuledOut()
				}
			}
			matched = matched || doubtful
			if doubtful && !haveChangelog {
				report.NoChangelog = append(report.NoChangelog, software.Name)
			}
		}
	}
	site.SortPackageFindings(report.Results)
	report.Total = len(report.Results)
	report.Results = limited(report.Results, *limit, out.value)

	switch out.value {
	case "json":
		enc := json.NewEncoder(a.stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		enc.Encode(report)
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write(append([]string{"package", "version", "compared_version", "manager", "distro_package", "installed", "places"}, findingColumns...))
		for _, f := range report.Results {
			row := []string{f.Package, f.Version, f.Compared, f.Manager, strconv.FormatBool(f.Distro),
				strings.Join(f.Installed, ";"), strings.Join(f.Places, ";")}
			for i := range row {
				row[i] = cell(row[i])
			}
			w.Write(append(row, findingRow(f.Finding)...))
		}
		w.Flush()
	case "ids":
		seen := map[string]bool{} // several packages can have the same one
		for _, f := range report.Results {
			if !seen[f.ID] {
				seen[f.ID] = true
				fmt.Fprintln(a.stdout, clean(f.ID))
			}
		}
	default:
		report.write(a.stdout)
	}
	// A match is certain, whatever else could not be read, so it goes first.
	switch {
	case *fail && matched:
		return exitMatch
	case incomplete:
		return exitFailure
	}
	return exitOK
}

// read reads the package managers named, or all that are in use if none are, and
// returns the lists. How it went for each is added to the report.
func (r *scanReport) read(host *inventory.Host, managers []string) []*inventory.List {
	named := len(managers) > 0
	if !named {
		managers = inventory.Managers
	}
	var lists []*inventory.List
	for _, m := range managers {
		list, err := host.Read(m)
		switch {
		case err == nil:
			lists = append(lists, list)
			r.add(list)
		case named || !errors.Is(err, inventory.ErrNone):
			r.Sources = append(r.Sources, &scanSource{Manager: m, Error: err.Error()})
		}
	}
	return lists
}

// add adds a list that was read to the report's sources.
func (r *scanReport) add(list *inventory.List) {
	r.Sources = append(r.Sources, &scanSource{
		Manager: list.Manager, Place: list.Place, Packages: len(list.Packages), Notes: list.Notes,
	})
}

// count adds a finding that is not listed to the counts.
func (l *scanLeft) count(f *site.PackageFinding) {
	switch f.Status {
	case affected.Named:
		l.Named++
	case affected.NotListed:
		l.NotListed++
	case affected.NotAffected:
		l.NotAffected++
	default:
		l.Unknown++
		if f.Pressing() {
			l.UnknownPressing++
		}
	}
}

// applyChangelogs changes the status of those findings that the package's own
// changelog names, since the distribution has most likely fixed them. It returns
// false if there is something it could have changed, but no changelog. host is
// nil when the packages are not from this machine.
func applyChangelogs(host *inventory.Host, s *site.Software, found []*site.PackageFinding) bool {
	open := func(f *site.PackageFinding) bool { return !f.Status.RuledOut() }
	// Only for these two are there changelogs at all.
	if s.Manager != inventory.Dpkg && s.Manager != inventory.RPM || !slices.ContainsFunc(found, open) {
		return true
	}
	if host == nil {
		return false
	}
	// Packages of one source share its changelog, but not all have it on disk.
	for _, p := range s.Installed {
		named := host.Named(s.Manager, p)
		if len(named) == 0 {
			continue
		}
		for _, f := range found {
			if open(f) && named[f.ID] {
				f.Status, f.FixNote = affected.Named, "named in the changelog of the installed package "+p.Name
			}
		}
		return true
	}
	return false
}

// write prints the report to w as text: findings by package, then what was read,
// left out and never checked.
func (r *scanReport) write(w io.Writer) {
	// Put the findings of a package together, with the package that has the most
	// urgent one first. The results are in order of urgency already.
	type software struct{ manager, name, version string }
	groups := map[software][]*site.PackageFinding{}
	var order []software
	for _, f := range r.Results {
		key := software{f.Manager, f.Package, f.Version}
		if groups[key] == nil {
			order = append(order, key)
		}
		groups[key] = append(groups[key], f)
	}
	seen := map[affected.Status]bool{} // to explain only the words that were used
	distro := false
	for _, key := range order {
		found := groups[key]
		title := fmt.Sprintf("%s %s (%s)", key.name, key.version, key.manager)
		if len(found[0].Installed) > 0 {
			title += ", installed: " + some(found[0].Installed, 5)
		}
		wrap(w, "", title)
		if len(found[0].Places) > 0 {
			wrap(w, "  in ", some(found[0].Places, 2))
		}
		// One line of facts for each, then what the vulnerability is about.
		for _, f := range found {
			seen[f.Status], distro = true, distro || f.Distro
			writeFacts(w, "  ", f.Finding)
			if f.Headline != "" {
				wrap(w, "      ", f.Headline)
			}
			if f.Status == affected.IsAffected && f.FixedIn == "" {
				wrap(w, "      ", "Fix: "+f.FixNote)
			}
			// What the sources call it, so that a wrong match can be spotted.
			wrap(w, "      ", "Matched: "+some(f.Products, 3))
		}
		fmt.Fprintln(w)
	}

	text := findingCount(r.Total) + " listed."
	if len(r.Results) < r.Total {
		text = fmt.Sprintf("%d of %s; --limit 0 shows all.", len(r.Results), findingCount(r.Total))
	}
	fmt.Fprintln(w, text)
	explain(w, seen)
	if n := r.Left.Unknown; n > 0 {
		text := fmt.Sprintf("%d more to check by hand, as versions cannot be compared or are not stated", n)
		if p := r.Left.UnknownPressing; p > 0 {
			text += fmt.Sprintf("; %d of them exploited now or in CISA KEV", p)
		}
		wrap(w, "", text+". --unknown lists them.")
	}
	leftOut(w, []reason{
		{r.Left.Named, "named in the package's changelog, so most likely fixed"},
		{r.Left.NotListed, "whose listed ranges leave the version out"},
		{r.Left.NotAffected, "whose source states the version is not affected"},
	}, "--all lists them.")
	leftOut(w, []reason{{r.Left.Filtered, "that did not pass the filters"}}, "")

	heading(w, strings.TrimSpace("Checked "+r.System))
	for _, s := range r.Sources {
		if s.Error != "" {
			field(w, s.Manager, "NOT CHECKED: "+s.Error)
			continue
		}
		field(w, s.Manager, fmt.Sprintf("%s in %s", plural(s.Packages, "package"), s.Place))
		for _, note := range s.Notes {
			field(w, "", note)
		}
	}
	fmt.Fprintln(w)
	if distro {
		wrap(w, "", "Distributions add fixes without changing the upstream version, so an affected package may be fixed "+
			"already: check your distribution's advisory.")
	}
	if len(r.NoChangelog) > 0 {
		wrap(w, "", "No changelog could be read for "+some(r.NoChangelog, 5)+". Fixes that the distribution has added "+
			"to those are listed as if they were missing. Slim images leave changelogs out.")
	}
	if slices.ContainsFunc(r.Sources, func(s *scanSource) bool { return !inventory.IsDistro(s.Manager) }) {
		wrap(w, "", "The names of packages from npm, PyPI, Maven and the like come from OSV's advisories, which do not cover "+
			"every vulnerability. A scanner's report, passed to cvecat triage, can show more.")
	}
	writeCoverage(w, r.Records, r.Built)
}

// some joins the first most of texts with commas, and says how many are left.
func some(texts []string, most int) string {
	if n := len(texts); n > most {
		return fmt.Sprintf("%s and %d more", strings.Join(texts[:most], ", "), n-most)
	}
	return strings.Join(texts, ", ")
}

// readInput returns the content of a file, or of standard input for "-".
func (a *app) readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(a.stdin)
	}
	return os.ReadFile(path)
}

// inputName returns what to call an input in messages.
func inputName(path string) string {
	if path == "-" {
		return "standard input"
	}
	return path
}
