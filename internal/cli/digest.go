// The digest command: cve.cat's weekly digest, a selection made by reviewers.

package cli

import (
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cve-cat/cvecat-cli/internal/site"
)

// digestAbout is the text of "cvecat digest -h" between the usage line and the
// flags.
const digestAbout = `Show an issue of cve.cat's weekly digest: ten summaries picked by reviewers.
WEEK is the day it was sent; without one, show the latest. --list lists the
issues there are.

An issue is as it was sent. For what is known now, pass its IDs on:
  cvecat show $(cvecat digest --format ids)`

// digest runs the digest command with the arguments after its name, and returns
// the exit code.
func (a *app) digest(args []string) int {
	fs := a.flags("digest [WEEK] [flags]", digestAbout)
	out := formatFlag(fs, "text", "json", "csv", "ids")
	list := fs.Bool("list", false, "list the issues there are")
	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(args) > 1 || *list && len(args) > 0 {
		return a.usageError("digest takes one WEEK at most, and none with --list")
	}
	s := a.connect()
	if *list {
		return a.digestList(s, out.value)
	}
	week := ""
	if len(args) == 1 {
		var ok bool
		if week, ok = parseDay(args[0], a.now().UTC()); !ok {
			return a.usageError("%q is not a date such as 2026-12-31", args[0])
		}
	}
	d, err := s.Digest(week)
	if errors.Is(err, site.ErrNoDigest) {
		a.log(`no digest was sent on that day; "cvecat digest --list" lists them`)
		return exitNotFound
	}
	if err != nil {
		return a.failed(err)
	}

	switch out.value {
	case "json":
		fmt.Fprintf(a.stdout, "%s\n", strings.TrimSpace(string(d.JSON)))
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write([]string{"week", "id", "rating", "label", "risk", "epss", "kev", "exploited_by", "cvss", "headline", "url"})
		for _, e := range d.Entries {
			risk, label, epss, cvss := "", "", "", "" // empty is "not scored"
			if e.Risk != nil {
				risk, label = strconv.Itoa(e.Risk.Score), e.Risk.Label
			}
			if e.EPSS != nil {
				epss = strconv.FormatFloat(*e.EPSS, 'f', -1, 64)
			}
			if e.CVSS != nil {
				cvss = strconv.FormatFloat(*e.CVSS, 'f', 1, 64)
			}
			row := []string{d.Week, e.ID, e.Rating, label, risk, epss, strconv.FormatBool(e.KEV), strings.Join(e.ExploitedBy, ";"), cvss, e.Headline, e.URL}
			for i := range row {
				row[i] = cell(row[i])
			}
			w.Write(row)
		}
		w.Flush()
	case "ids":
		for _, e := range d.Entries {
			fmt.Fprintln(a.stdout, clean(e.ID))
		}
	default:
		w := a.stdout
		wrap(w, "", d.Subject)
		fmt.Fprintln(w)
		writeFactsHeading(w)
		for _, e := range d.Entries {
			facts := site.Facts{ID: e.ID, Rating: e.Rating, EPSS: e.EPSS}
			if e.Risk != nil {
				facts.Risk, facts.Label = &e.Risk.Score, e.Risk.Label
			}
			if e.KEV {
				facts.KEVAdded = d.Week // the issue does not say when; the table only shows that it was
			}
			writeFactsLine(w, &facts)
			wrap(w, "    ", e.Headline)
			if e.TLDR != "" {
				fmt.Fprintln(w)
				wrap(w, "    ", e.TLDR)
				fmt.Fprintln(w)
			}
		}
		fmt.Fprintln(w)
		wrap(w, "", "As sent on "+stamp(d.SentAt)+". "+d.URL)
	}
	return exitOK
}

// digestList prints the issues of the digest, the newest first, and returns the
// exit code.
func (a *app) digestList(s *site.Site, format string) int {
	digests, err := s.Digests()
	if err != nil {
		return a.failed(err)
	}
	switch format {
	case "json":
		if digests == nil {
			digests = []site.DigestInfo{} // so that JSON has [] and not null
		}
		writeJSON(a.stdout, digests)
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write([]string{"week", "subject", "url"})
		for _, d := range digests {
			w.Write([]string{cell(d.Week), cell(d.Subject), cell(d.URL)})
		}
		w.Flush()
	case "ids":
		return a.usageError("--format ids needs one issue, not --list")
	default:
		for _, d := range digests {
			wrap(a.stdout, clean(d.Week)+"  ", d.Subject)
		}
	}
	return exitOK
}
