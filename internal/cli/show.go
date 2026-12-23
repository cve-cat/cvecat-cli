// The show command: everything cve.cat has on the vulnerabilities named, as
// text to read, as CSV, or as the JSON cve.cat serves.

package cli

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
	"github.com/cve-cat/cvecat-cli/internal/site"
)

// sourceNames says who reports exploitation, by the names in the data.
// VulnCheck asks to be credited by this name. A source missing here is shown
// by its name in the data.
var sourceNames = map[string]string{
	"cisa_kev":      "CISA KEV",
	"cisa_ssvc":     "CISA SSVC",
	"eu_kev":        "EU KEV (ENISA)",
	"vulncheck_kev": "VulnCheck KEV",
	"honeypots":     "honeypots (CIRCL sightings)",
}

// labelMeaning explains the risk labels, from https://cve.cat/about/#risk. A
// label missing here is shown without an explanation.
var labelMeaning = map[string]string{
	"Reported":   "exploitation reported publicly, not confirmed",
	"Confirmed":  "exploitation confirmed, with no sign of it in the last 30 days",
	"Active":     "exploitation is going on now",
	"Widespread": "heavy, current exploitation",
}

// How much of the long lists text output shows. Some records name hundreds of
// versions or links, which would push everything else off the screen; the
// output says how many were left out, and JSON has them all.
const (
	maxVersions   = 8  // per affected product
	maxAffected   = 12 // products
	maxReferences = 12 // links
)

// show runs the show command with the arguments after its name, and returns
// the exit code. It shows what it can: an ID that is not found does not stop
// the others, but does set the code.
func (a *app) show(args []string) int {
	fs := a.flags("show ID... [flags]", "Show everything cve.cat has on one or more vulnerabilities.\n"+
		"IDs are CVE IDs (2021-44228 will do) or others, such as GHSA IDs.")
	out := formatFlag(fs, "text", "json", "csv")
	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(args) == 0 {
		return a.usageError("show needs at least one ID, such as CVE-2021-44228")
	}
	// Check every ID before asking for any, so that a typing mistake at the
	// end does not cost a wait first. An ID given twice is shown once.
	var ids []string
	for _, arg := range args {
		id, ok := site.NormalizeID(arg)
		if !ok {
			return a.usageError("%q is not a vulnerability ID", arg)
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}

	s := a.connect()
	table := csv.NewWriter(a.stdout)
	if out.value == "csv" {
		table.Write(recordColumns) // even if no row follows, so that the file is valid
	}
	defer table.Flush() // into a.stdout, which run flushes after this
	shown := 0          // to know when a separator is needed
	// Look up and print one record at a time, so that a long list does not
	// have to fit in memory.
	for _, id := range ids {
		r, err := s.Record(id)
		if err != nil {
			// Name the ID, as several can be asked for at once. "Not found"
			// also gets the usual reasons, because it is no proof that the ID
			// is invalid.
			if errors.Is(err, fetch.ErrNotFound) {
				err = fmt.Errorf("%s: %w (it may be reserved, rejected, brand new or mistyped)", id, err)
			} else {
				err = fmt.Errorf("%s: %w", id, err)
			}
			// Of several errors the first sets the code, except that "could
			// not ask" beats "not found": the answer is incomplete then, and
			// that matters more to a script.
			if c := a.failed(err); code == exitOK || c == exitUnavailable {
				code = c
			}
			var un *fetch.Unavailable
			if errors.As(err, &un) {
				break // the next one would only fail as slowly
			}
			continue
		}
		switch out.value {
		case "json":
			a.stdout.Write(r.JSON)
			fmt.Fprintln(a.stdout)
		case "csv":
			table.Write(recordRow(r))
		default:
			if shown > 0 {
				fmt.Fprintf(a.stdout, "\n%s\n\n", strings.Repeat("-", width))
			}
			writeRecord(a.stdout, r)
		}
		shown++
	}
	return code
}

// The names that signals.csv on cve.cat also has mean the same as there.
var recordColumns = []string{
	"id", "rating", "label", "risk", "epss", "kev_added", "exploited_by", "ransomware",
	"exploited_since", "kev_due", "cvss", "cvss_severity", "cvss_vector", "cwes",
	"published", "title", "headline", "url",
}

// recordRow returns a record as a CSV row, in the order of recordColumns. A
// value the record does not have is an empty cell.
func recordRow(r *site.Record) []string {
	// Filled by column name, so that columns can be reordered or added without
	// counting positions.
	c := map[string]string{
		"id": r.ID, "ransomware": strconv.FormatBool(r.Ransomware()), "cwes": strings.Join(r.CWEs, ";"),
		"published": day(r.Published), "title": r.Title, "url": r.PageURL,
	}
	if r.Writeup != nil {
		c["rating"], c["headline"] = r.Writeup.Rating, r.Writeup.Headline
	}
	if r.Risk != nil {
		c["risk"], c["label"] = strconv.Itoa(r.Risk.Score), r.Risk.Label
	}
	if r.EPSS != nil {
		c["epss"] = strconv.FormatFloat(r.EPSS.Score, 'f', -1, 64)
	}
	if r.KEV != nil {
		c["kev_added"], c["kev_due"] = r.KEV.DateAdded, r.KEV.DueDate
	}
	if r.Exploited != nil {
		c["exploited_by"], c["exploited_since"] = strings.Join(r.Exploited.Sources, ";"), r.Exploited.Since
	}
	if r.CVSS != nil {
		c["cvss"] = strconv.FormatFloat(r.CVSS.Score, 'f', 1, 64)
		c["cvss_severity"], c["cvss_vector"] = strings.ToLower(r.CVSS.Severity), r.CVSS.Vector
	}
	// Now put the values in order, and make each safe for spreadsheets.
	row := make([]string, len(recordColumns))
	for i, name := range recordColumns {
		row[i] = cell(c[name])
	}
	return row
}

// writeRecord prints a record to w as text. What decides how urgent it is
// comes first; the long lists come last.
func writeRecord(w io.Writer, r *site.Record) {
	// A reviewer's headline is clearer than most CVE titles.
	title := r.Title
	if r.Writeup != nil {
		title = r.Writeup.Headline
	}
	wrap(w, clean(r.ID)+"  ", title)
	fmt.Fprintf(w, "%s\n\n", r.PageURL)

	if r.State == "REJECTED" {
		field(w, "State", "REJECTED: this ID was withdrawn")
	}
	writeScores(w, r)
	writeExploitation(w, r)
	if len(r.CWEs) > 0 {
		field(w, "Weakness", strings.Join(r.CWEs, ", "))
	}
	published := day(r.Published)
	if published == "" {
		published = "unknown"
	}
	if r.Assigner != "" {
		published += " by " + r.Assigner
	}
	if r.Modified != "" {
		published += "; modified " + day(r.Modified)
	}
	field(w, "Published", published)
	if len(r.Aliases) > 0 {
		field(w, "Also known as", strings.Join(r.Aliases, ", "))
	}

	// A reviewed summary says the same as the description and more, so only
	// one of them is printed. The heading of the description says whose words
	// those are, so that they are not taken for cve.cat's.
	if r.Writeup != nil {
		writeSummary(w, r.Writeup)
	} else if r.Description != "" {
		heading(w, "Description (from the CVE record or advisory)")
		paragraphs(w, r.Description)
	}
	writeAffected(w, r)
	writeReferences(w, r)
}

// heading prints the title of a section to w, with a blank line above.
func heading(w io.Writer, text string) { fmt.Fprintf(w, "\n%s\n", text) }

// writeScores prints the four judgments of a record to w: cve.cat's risk
// score, its rating, CVSS and EPSS. They measure different things and often
// disagree, so each line says what it is, and a missing one says so instead of
// being left out.
func writeScores(w io.Writer, r *site.Record) {
	risk := "no score yet"
	if r.Risk != nil {
		risk = fmt.Sprintf("%d of 100", r.Risk.Score)
		if r.Risk.Label != "" {
			risk += ", " + r.Risk.Label
			// cve.cat may add labels; those are shown without a meaning.
			if m := labelMeaning[r.Risk.Label]; m != "" {
				risk += ": " + m
			}
		}
	}
	field(w, "Risk", risk)
	if r.Writeup != nil {
		field(w, "cve.cat rating", r.Writeup.Rating+" (a reviewer's judgment, not CVSS)")
	} else {
		field(w, "cve.cat rating", "none; no reviewed summary")
	}
	cvss := "not scored"
	if r.CVSS != nil {
		cvss = strings.TrimSpace(fmt.Sprintf("%.1f %s", r.CVSS.Score, strings.ToLower(r.CVSS.Severity)))
		if r.CVSS.Vector != "" {
			cvss += ", " + r.CVSS.Vector
		}
	}
	field(w, "CVSS", cvss)
	epss := "not scored yet"
	if r.EPSS != nil {
		epss = percent(r.EPSS.Score) + " chance of exploitation in 30 days"
		if r.EPSS.Date != "" {
			epss += ", as of " + r.EPSS.Date
		}
	}
	field(w, "EPSS", epss)
}

// writeExploitation prints to w what is known about exploitation (who reports
// it, since when, public code) and which detection rules exist.
func writeExploitation(w io.Writer, r *site.Record) {
	if r.Exploited != nil {
		names := make([]string, len(r.Exploited.Sources))
		// Translate the names, and keep any that is not known here.
		for i, s := range r.Exploited.Sources {
			if names[i] = sourceNames[s]; names[i] == "" {
				names[i] = s
			}
		}
		text := "yes, per " + strings.Join(names, ", ")
		if r.Exploited.Since != "" {
			text = "since " + r.Exploited.Since + ", per " + strings.Join(names, ", ")
		}
		field(w, "Exploited", text)
	} else {
		// Not "no": cve.cat only knows what its sources report.
		field(w, "Exploited", "no reports known to cve.cat")
	}
	if r.KEV != nil {
		text := "added " + r.KEV.DateAdded
		if r.KEV.DueDate != "" {
			text += ", due " + r.KEV.DueDate
		}
		field(w, "CISA KEV", text)
		if r.KEV.RequiredAction != "" {
			field(w, "", r.KEV.RequiredAction)
		}
	}
	if r.Ransomware() {
		field(w, "Ransomware", "known use in ransomware campaigns")
	}
	if r.SSVC != nil {
		var parts []string
		// CISA does not always fill in all three points, so print those it
		// did.
		for _, p := range [][2]string{{"exploitation", r.SSVC.Exploitation}, {"automatable", r.SSVC.Automatable},
			{"technical impact", r.SSVC.TechnicalImpact}} {
			if p[1] != "" {
				parts = append(parts, p[0]+" "+p[1])
			}
		}
		field(w, "CISA SSVC", strings.Join(parts, ", "))
	}

	// Public code is counted but not linked: that it exists raises the risk,
	// but this program does not hand it out.
	var code []string
	if x := r.Exploits; x != nil {
		if x.Metasploit != nil {
			code = append(code, plural(len(x.Metasploit.Modules), "Metasploit module")+since(x.Metasploit.FirstSeen))
		}
		if x.ExploitDB != nil {
			code = append(code, fmt.Sprintf("%d on Exploit-DB", x.ExploitDB.Count)+since(x.ExploitDB.FirstSeen))
		}
		if x.Nuclei != nil {
			code = append(code, plural(len(x.Nuclei.Templates), "Nuclei scanner check")+since(x.Nuclei.FirstSeen))
		}
		if x.GitHub != nil {
			code = append(code, plural(x.GitHub.Repos, "GitHub repo")+" naming it (unchecked)")
		}
	}
	if len(code) > 0 {
		field(w, "Public code", strings.Join(code, "; "))
	}
	// Detection rules are for defenders, so these are named and linked.
	if d := r.Detections; d != nil {
		if d.ETOpen != nil {
			var sids []string
			for _, s := range d.ETOpen.Signatures {
				sids = append(sids, strconv.Itoa(s.SID))
			}
			field(w, "Detection", "Emerging Threats Open signatures "+strings.Join(sids, ", ")+since(d.ETOpen.Since))
		}
		if d.Sigma != nil {
			for _, rule := range d.Sigma.Rules {
				text := "Sigma rule \"" + rule.Title + "\""
				if rule.Author != "" {
					text += " by " + rule.Author
				}
				field(w, "Detection", text+", "+rule.URL)
			}
		}
	}
}

// since returns " since DATE" to add to a phrase, or "" when the date is not
// known.
func since(date string) string {
	if date == "" {
		return ""
	}
	return " since " + day(date)
}

// writeSummary prints a reviewed summary to w, with its source numbers. The
// heading says when a person reviewed it.
func writeSummary(w io.Writer, s *site.Writeup) {
	heading(w, fmt.Sprintf("Summary (reviewed by a person %s, revision %d)", day(s.ReviewedAt), s.Revision))
	wrap(w, "  ", statement(s.TLDR))
	// Print the sections in the order of the pages on cve.cat, leaving out
	// those the summary does not have. Exploitation is a single statement and
	// is made a list of one, to fit the others.
	for _, part := range []struct {
		name  string
		items []site.Statement
	}{
		{"Who is exposed", s.BlastRadius},
		{"Exploitation", []site.Statement{s.Exploitation}},
		{"What to do", s.Remediation},
		{"Workarounds", s.Workarounds},
		{"Detection", s.Detection},
	} {
		if len(part.items) == 0 || part.items[0].Text == "" {
			continue
		}
		heading(w, part.name)
		for _, item := range part.items {
			wrap(w, "  - ", statement(item))
		}
	}
	if s.RatingNote != "" {
		heading(w, "Why this rating")
		wrap(w, "  ", s.RatingNote)
	}
	if len(s.Sources) > 0 {
		heading(w, "Sources")
		// The numbered list that the numbers in the text refer to. A source
		// that may lead to exploit code keeps its number and title, without
		// the link.
		for _, src := range s.Sources {
			text := src.Title
			if src.URL != "" && !site.ExploitLink(src.URL, nil) {
				text += ", " + src.URL
			}
			wrap(w, fmt.Sprintf("  [%d] ", src.N), text)
		}
	}
}

// statement returns a statement followed by the numbers of its sources, such
// as "Text. [1, 3]".
func statement(s site.Statement) string {
	if len(s.Sources) == 0 {
		return s.Text
	}
	nums := make([]string, len(s.Sources))
	for i, n := range s.Sources {
		nums[i] = strconv.Itoa(n)
	}
	return s.Text + " [" + strings.Join(nums, ", ") + "]"
}

// writeAffected prints the affected products and versions to w, as the sources
// word them. Comparing them with a version is not this command's job.
func writeAffected(w io.Writer, r *site.Record) {
	if len(r.Affected) == 0 {
		return
	}
	heading(w, "Affected versions, as the sources state them")
	// One bullet per product.
	for i, e := range r.Affected {
		if i == maxAffected {
			fmt.Fprintf(w, "  ... and %d more; see --format json\n", len(r.Affected)-i)
			break
		}
		// Sources differ in which of the name fields they fill. The vendor
		// goes in front, unless the product's name starts with it already.
		name := e.Product
		if name == "" {
			name = e.Package
		}
		if e.Vendor != "" && !strings.HasPrefix(strings.ToLower(name), strings.ToLower(e.Vendor)) {
			name = strings.TrimSpace(e.Vendor + " " + name)
		}
		versions := "no versions stated"
		if n := len(e.Versions); n > maxVersions {
			versions = strings.Join(e.Versions[:maxVersions], "; ") + fmt.Sprintf("; and %d more", n-maxVersions)
		} else if n > 0 {
			versions = strings.Join(e.Versions, "; ")
		}
		wrap(w, "  - ", name+": "+versions)
	}
}

// writeReferences prints a record's links to w, without those that may lead to
// exploit code. It says how many those are, so that nobody takes the list for
// complete.
func writeReferences(w io.Writer, r *site.Record) {
	var links []string
	hidden := 0
	// Sort the links first, since the limit below must only count those that
	// are shown.
	for _, ref := range r.References {
		if site.ExploitLink(ref.URL, ref.Tags) {
			hidden++
		} else {
			links = append(links, ref.URL)
		}
	}
	if len(links)+hidden == 0 {
		return
	}
	heading(w, "References")
	// Then print them, up to the limit.
	for i, l := range links {
		if i == maxReferences {
			fmt.Fprintf(w, "  ... and %d more; see --format json\n", len(links)-i)
			break
		}
		wrap(w, "  ", l)
	}
	if hidden > 0 {
		fmt.Fprintf(w, "  (%s to possible exploit code not listed)\n", plural(hidden, "link"))
	}
}
