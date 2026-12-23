// The check command: is this version of a product affected by anything cve.cat
// has a signal for? This file reads the arguments and prints the findings. The
// site package joins the data, and the affected package does the matching.

package cli

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/affected"
	"github.com/cve-cat/cvecat-cli/internal/site"
	"github.com/cve-cat/cvecat-cli/internal/version"
)

// checkAbout is the text of "cvecat check -h" between the usage line and the
// flags.
const checkAbout = `Check one product, package or package URL against the versions that sources
state are affected. Without a VERSION, everything that names it is listed.

Only vulnerabilities with a signal are checked: reported exploitation, a CISA
KEV listing, a reviewed summary or a raised risk score. No finding is NOT an
all-clear. cve.cat is not a full vulnerability database.

NAME must be the whole name; case and punctuation do not matter. Quote a name
of several words.

Examples:
  cvecat check openssl 3.0.1
  cvecat check "windows server 2019" --vendor microsoft --exploited
  cvecat check pkg:pypi/django@4.2.1
  cvecat check openssl 3.0.2-0ubuntu1.10 --distro deb
  cvecat check linux $(uname -r)`

// maxStatements is how many statements about versions text output shows per
// finding. The Linux kernel has one or two per branch, dozens in all.
const maxStatements = 4

// statusText words the statuses for text output, short enough for its column.
var statusText = map[affected.Status]string{
	affected.IsAffected:     "affected",
	affected.Unknown:        "check by hand",
	affected.NoVersionGiven: "-",
	affected.NotStated:      "no versions",
	affected.NotListed:      "not listed",
	affected.Named:          "in changelog",
	affected.NotAffected:    "unaffected",
}

// statusMeaning explains those that need it, below the table.
var statusMeaning = map[affected.Status]string{
	affected.Unknown:     "the version cannot be compared with what the sources state, or their text cannot be read by a program",
	affected.NotStated:   "a source names the product but no versions",
	affected.NotListed:   "outside the affected ranges listed; no source says that it is safe",
	affected.Named:       "the installed package's changelog names it, so it is most likely fixed there",
	affected.NotAffected: "a source states that this version is not affected",
}

// distros has the values of --distro, and which package manager's version form
// each stands for.
var distros = map[string]string{
	"deb": version.Deb, "rpm": version.RPM, "apk": version.APK, "pacman": version.Pacman,
}

// kernelRelease matches what "uname -r" adds to the kernel's own version, such
// as "-45-generic" or "-427.el9.x86_64". Pre-releases ("-rc1") have no digit
// there, so they are left alone.
var kernelRelease = regexp.MustCompile(`^(\d+(?:\.\d+)+(?:-rc\d+)?)-\d.*$`)

// distroVersion matches versions that most likely come from a distribution's
// package: with an epoch ("1:3.0.7") or a revision ("3.0.2-0ubuntu1.10").
var distroVersion = regexp.MustCompile(`^\d+:\d|^\d[^-]*-r?\d`)

// check runs the check command with the arguments after its name, and returns
// the exit code. Finding nothing is a valid answer, and so is finding much, unless
// --fail asks for a difference.
func (a *app) check(args []string) int {
	fs := a.flags("check NAME [VERSION] [flags]", checkAbout)
	var q site.CheckQuery
	out := formatFlag(fs, "text", "json", "csv", "ids")
	fs.StringVar(&q.Product.Vendor, "vendor", "", "only products of vendors with this `name`, or part of it")
	fs.StringVar(&q.Product.Ecosystem, "ecosystem", "", "only packages of this `ecosystem`, such as PyPI, npm or Maven")
	distro := choiceFlag(fs, "distro", "VERSION is that of a distribution's package, as this package `manager` writes it",
		"", "deb", "rpm", "apk", "pacman")
	fs.BoolVar(&q.Product.StripSuffixes, "strip-suffixes", false,
		"also try NAME without the ending of a distribution subpackage: openssl-libs as openssl")
	levelFlag(fs, &q.MinLabel, "label", "risk `label` Reported, Confirmed, Active or Widespread, or above", site.Labels)
	exploited := fs.Bool("exploited", false, "exploitation is going on now: --label Active")
	fs.BoolVar(&q.KEV, "kev", false, "listed in CISA KEV")
	fs.BoolVar(&q.RuledOut, "all", false, "also list what the version is outside of, or unaffected by")
	fail := failFlag(fs)
	limit := limitFlag(fs)

	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(args) == 0 || len(args) > 2 {
		return a.usageError(`check needs a name and at most one version; quote a name of several words, as in "exchange server"`)
	}
	if strings.TrimSpace(args[0]) == "" {
		return a.usageError("the name is empty")
	}
	if *exploited {
		q.MinLabel = atLeastActive(q.MinLabel)
	}
	manager := distros[distro.value]
	if strings.HasPrefix(strings.ToLower(args[0]), "pkg:") {
		p, ok := affected.ParsePURL(args[0])
		if !ok {
			return a.usageError("%q is not a package URL such as pkg:pypi/django@4.2.1", args[0])
		}
		q.Product.PURL, q.Version = &p, p.Version
		if manager == "" {
			manager = p.Type // Upstream ignores those that are no distribution's
		}
	} else {
		q.Product.Name = args[0]
	}
	if len(args) == 2 {
		// An empty one is most likely a failed $(command), and must not turn into
		// a list for every version.
		if q.Version = strings.TrimSpace(args[1]); q.Version == "" {
			return a.usageError("the version is empty; leave it out to list everything that names the product")
		}
	}
	given := q.Version
	fromDistro := q.Version != "" && slices.Contains([]string{version.Deb, version.RPM, version.APK, version.Pacman}, manager)
	if fromDistro {
		q.Version = version.Upstream(manager, q.Version)
	} else if m := kernelRelease.FindStringSubmatch(q.Version); m != nil && affected.IsKernel(q.Product.SearchName()) {
		// Read as it is, "6.8.0-45" would be a pre-release of 6.8.0.
		q.Version, fromDistro = m[1], true
	} else if q.Product.PURL == nil && distroVersion.MatchString(q.Version) {
		// For the same reason. It is not cut without asking, as it could be right.
		a.log("%s looks like the version of a distribution's package; if it is, add --distro deb, rpm, apk or pacman "+
			"for a correct answer", q.Version)
	}

	checker, err := a.connect().Checker()
	if err != nil {
		return a.failed(err)
	}
	findings, scope := checker.Check(q)
	r := checkReport{
		Name: args[0], Version: given, Compared: q.Version, Distro: fromDistro,
		Searched: scope, Total: len(findings), Results: findings,
	}
	r.Results = limited(findings, *limit, out.value)
	code = exitOK
	if *fail && slices.ContainsFunc(findings, func(f *site.Finding) bool { return !f.Status.RuledOut() }) {
		code = exitMatch
	}

	switch out.value {
	case "json":
		if r.Results == nil {
			r.Results = []*site.Finding{} // so that JSON has [] and not null
		}
		enc := json.NewEncoder(a.stdout)
		enc.SetEscapeHTML(false) // versions are full of < and >
		enc.SetIndent("", "  ")
		enc.Encode(r)
		return code
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write(findingColumns)
		for _, f := range r.Results {
			w.Write(findingRow(f))
		}
		w.Flush()
	case "ids":
		for _, f := range r.Results {
			fmt.Fprintln(a.stdout, clean(f.ID))
		}
	default:
		r.write(a.stdout, &q)
		return code
	}
	// There is no place for this in the other formats, and an empty list would
	// look like an answer when the name was only mistyped.
	if scope.Named == 0 {
		a.log("no vulnerability with a signal names %q; that is not an all-clear", args[0])
	}
	return code
}

// checkReport is the answer in the form --format json writes. Scripts depend on
// its names.
type checkReport struct {
	Name     string           `json:"name"` // as given
	Version  string           `json:"version,omitempty"`
	Compared string           `json:"compared_version,omitempty"` // without what a distribution added
	Distro   bool             `json:"distro_package"`             // so fixes may have been backported
	Searched *site.CheckScope `json:"searched"`
	Total    int              `json:"total"` // before the limit
	Results  []*site.Finding  `json:"results"`
}

// findingColumns are the columns of CSV output. The names that other commands
// also have mean the same there.
var findingColumns = []string{
	"id", "status", "fixed_in", "fix_note", "rating", "label", "risk", "epss", "kev_added", "exploited_by", "ransomware",
	"headline", "matched_by", "products", "versions", "url",
}

// findingRow returns a finding as a CSV row, in the order of findingColumns. A
// value the finding does not have is an empty cell.
func findingRow(f *site.Finding) []string {
	risk, epss := "", ""
	if f.Risk != nil {
		risk = strconv.Itoa(*f.Risk)
	}
	if f.EPSS != nil {
		epss = strconv.FormatFloat(*f.EPSS, 'f', -1, 64)
	}
	row := []string{f.ID, string(f.Status), f.FixedIn, f.FixNote, f.Rating, f.Label, risk, epss, f.KEVAdded,
		strings.Join(f.ExploitedBy, ";"), strconv.FormatBool(f.Ransomware), f.Headline, f.MatchedBy,
		strings.Join(f.Products, ";"), strings.Join(f.Versions, "; "), f.URL}
	for i := range row {
		row[i] = cell(row[i])
	}
	return row
}

// write prints the report to w as text: the findings, what the words in them
// mean, and what was left out or never checked.
func (r *checkReport) write(w io.Writer, q *site.CheckQuery) {
	scope := r.Searched
	if scope.Named == 0 {
		wrap(w, "", fmt.Sprintf("No vulnerability with a signal names %q. That is not an all-clear: the name may "+
			"be spelled differently, and vulnerabilities without a signal are not checked.", r.Name))
		if len(scope.Similar) > 0 {
			heading(w, "Similar names")
			for _, name := range scope.Similar {
				wrap(w, "  ", name)
			}
		}
		if q.Product.PURL == nil && !q.Product.StripSuffixes && affected.StripSuffix(q.Product.Name) != "" {
			fmt.Fprintln(w)
			wrap(w, "", "This may be a distribution's subpackage. --strip-suffixes also tries "+
				affected.StripSuffix(q.Product.Name)+".")
		}
		fmt.Fprintln(w)
		r.writeScope(w)
		return
	}

	seen := map[affected.Status]bool{} // to explain only the words that were used
	if len(r.Results) > 0 {
		fmt.Fprintf(w, factsLine, "ID", "STATUS", "RISK", "KEV", "FIXED IN")
		// Per finding the facts in columns, then the headline if there is one, and
		// what the sources state, so that a wrong match can be spotted.
		for _, f := range r.Results {
			seen[f.Status] = true
			writeFacts(w, "", f)
			if f.Headline != "" {
				wrap(w, "    ", f.Headline)
			}
			versions := f.Versions
			if n := len(versions); n > maxStatements {
				versions = append(slices.Clone(versions[:maxStatements]), fmt.Sprintf("and %d more", n-maxStatements))
			}
			text := strings.Join(f.Products, " / ")
			if len(versions) > 0 {
				text += ": " + strings.Join(versions, "; ")
			}
			wrap(w, "    ", text)
			if f.Status == affected.IsAffected && f.FixedIn == "" {
				wrap(w, "    ", "Fix: "+f.FixNote)
			}
		}
		fmt.Fprintln(w)
	}

	if len(r.Results) < r.Total {
		fmt.Fprintf(w, "%d of %s; --limit 0 shows all.\n", len(r.Results), findingCount(r.Total))
	} else {
		fmt.Fprintf(w, "%s.\n", findingCount(r.Total))
	}
	explain(w, seen)
	hint := ""
	if scope.NotListed+scope.NotAffected > 0 {
		hint = "--all lists those left out for their version."
	}
	leftOut(w, []reason{
		{scope.NotListed, "whose listed ranges leave this version out"},
		{scope.NotAffected, "whose source states this version is not affected"},
		{scope.Filtered, "that did not pass the filters"},
	}, hint)
	if n := len(scope.Vendors); n > 1 && q.Product.Vendor == "" {
		names := scope.Vendors[:min(n, 8)]
		text := fmt.Sprintf("%d vendors use this name: %s", n, strings.Join(names, ", "))
		if len(names) < n {
			text += ", ..."
		}
		wrap(w, "", text+". --vendor picks one.")
	}
	if len(scope.Similar) > 0 {
		names := scope.Similar[:min(len(scope.Similar), 5)]
		wrap(w, "", "NOT checked, but similarly named: "+strings.Join(names, "; ")+".")
	}
	if slices.ContainsFunc(r.Results, func(f *site.Finding) bool { return strings.Contains(f.MatchedBy, "suffix strip") }) {
		wrap(w, "", "Some matched only without the name's ending: check that this subpackage has the affected code.")
	}
	fmt.Fprintln(w)
	r.writeScope(w)
}

// writeScope prints to w which version was compared and which vulnerabilities
// were checked, which decides how far the answer can be trusted.
func (r *checkReport) writeScope(w io.Writer) {
	if r.Distro {
		wrap(w, "", fmt.Sprintf("Compared as upstream version %s. Distributions add fixes without changing that "+
			"version, so an affected package may be fixed already: check your distribution's advisory.", r.Compared))
	}
	writeCoverage(w, r.Searched.Records, r.Searched.Built)
}

// writeCoverage prints to w how many vulnerabilities were checked, and how old
// the data is.
func writeCoverage(w io.Writer, records int, built time.Time) {
	wrap(w, "", fmt.Sprintf("Checked against %d vulnerabilities with a signal (exploitation, CISA KEV, a summary or a "+
		"raised risk score), not all there are. Data built %s.", records, stamp(built)))
}

// factsLine is the layout of a finding's facts, and of the heading above them.
const factsLine = "%-20s %-14s %-14s %-3s  %s\n"

// writeFacts prints a finding's facts to w in columns, behind indent.
func writeFacts(w io.Writer, indent string, f *site.Finding) {
	risk, kev, fixed := "-", "-", "-"
	if f.Risk != nil {
		risk = strings.TrimSpace(strconv.Itoa(*f.Risk) + " " + f.Label)
	}
	if f.KEVAdded != "" {
		kev = "yes"
	}
	if f.FixedIn != "" {
		fixed = f.FixedIn
	}
	fmt.Fprintf(w, indent+factsLine, clean(f.ID), statusText[f.Status], clean(risk), kev, clean(fixed))
}

// explain prints to w what those of the statuses in seen mean that need it.
func explain(w io.Writer, seen map[affected.Status]bool) {
	// In the order of the statuses, as Go's map order is random.
	for _, status := range []affected.Status{affected.Unknown, affected.NotStated, affected.NotListed, affected.Named, affected.NotAffected} {
		if seen[status] {
			wrap(w, "", fmt.Sprintf("%q: %s.", statusText[status], statusMeaning[status]))
		}
	}
}

// reason is why findings were left out, and how many.
type reason struct {
	n    int
	what string // continues "3 findings"
}

// leftOut prints to w how many findings were left out and why, then hint. It
// prints nothing if there were none.
func leftOut(w io.Writer, reasons []reason, hint string) {
	var parts []string
	for _, r := range reasons {
		if r.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", r.n, r.what))
		}
	}
	if len(parts) > 0 {
		wrap(w, "", "Not shown: "+strings.Join(parts, "; ")+". "+hint)
	}
}

// failFlag adds the --fail flag to fs and returns its value.
func failFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("fail", false, "exit with code 1 if something is listed that the version is not ruled out for")
}

// findingCount returns "1 vulnerability", "2 vulnerabilities" and so on.
func findingCount(n int) string {
	if n == 1 {
		return "1 vulnerability"
	}
	return strconv.Itoa(n) + " vulnerabilities"
}
