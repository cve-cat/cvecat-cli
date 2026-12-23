// The vendor command: what is new for one vendor, or which vendors there are.

package cli

import (
	"cmp"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/site"
)

// vendorAbout is the text of "cvecat vendor -h" between the usage line and the
// flags.
const vendorAbout = `Show the latest about one vendor: new records, reviewed summaries, and
vulnerabilities that got worse. cve.cat keeps the newest 30 entries of each,
which can be a day for a large vendor and years for a small one.

Without a NAME, list the vendors, those with the most exploited vulnerabilities
first. For all vulnerabilities of a vendor, use cvecat search --vendor.

Examples:
  cvecat vendor fortinet
  cvecat vendor "palo alto" --since 30d
  cvecat vendor --format csv > vendors.csv`

// vendor runs the vendor command with the arguments after its name, and returns
// the exit code.
func (a *app) vendor(args []string) int {
	now := a.now().UTC()
	fs := a.flags("vendor [NAME] [flags]", vendorAbout)
	out := formatFlag(fs, "text", "json", "csv", "ids")
	var since time.Time
	sinceGiven := false
	sinceFlag(fs, &since, &sinceGiven, "only entries of this `DATE` or later, or of the last hours, such as 24h", now)
	limit := limitFlag(fs)
	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(args) == 0 && (sinceGiven || out.value == "ids") {
		return a.usageError("--since and --format ids need a vendor's name")
	}
	name := strings.TrimSpace(strings.Join(args, " ")) // no need for quotes
	if len(args) > 0 && !strings.ContainsFunc(name, isWordRune) {
		return a.usageError("%q has no letters or digits", name)
	}
	s := a.connect()
	vendors, built, err := s.Vendors()
	if err != nil {
		return a.failed(err)
	}
	if name == "" {
		a.vendorList(vendors, built, *limit, out.value)
		return exitOK
	}

	v, close := site.FindVendor(vendors, name)
	if v == nil && len(close) == 0 {
		a.log("no vendor named %q; vendors with only a few records, none of them exploited, are not listed", name)
		return exitNotFound
	}
	if v == nil {
		var names []string
		for _, c := range close {
			names = append(names, fmt.Sprintf("%s (%s)", c.Slug, plural(c.Records, "record")))
		}
		return a.usageError("%q can be %d vendors; use one of these names: %s", name, len(close), some(names, 15))
	}
	feed, err := s.VendorFeed(v)
	if err != nil {
		return a.failed(err)
	}
	total := len(feed.Entries)
	feed.Entries = slices.DeleteFunc(feed.Entries, func(e *site.VendorEntry) bool { return e.At.Before(since) })
	// All entries are newer than the day asked for, so there most likely were
	// more that have dropped out.
	if sinceGiven && total > 0 && len(feed.Entries) == total {
		a.log("warning: only the newest %d entries are kept; there may be older ones since then", total)
	}
	matched := len(feed.Entries)
	feed.Entries = limited(feed.Entries, *limit, out.value)

	switch out.value {
	case "json":
		if feed.Entries == nil {
			feed.Entries = []*site.VendorEntry{} // so that JSON has [] and not null
		}
		writeJSON(a.stdout, feed)
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write(append([]string{"at", "kind", "title"}, factColumns...))
		for _, e := range feed.Entries {
			facts := e.Facts
			if facts == nil {
				facts = new(site.Facts)
			}
			w.Write(append([]string{e.At.UTC().Format(time.RFC3339), cell(e.Kind), cell(e.Title)}, factRow(facts)...))
		}
		w.Flush()
	case "ids":
		var done []string
		for _, e := range feed.Entries {
			if e.ID != "" && !slices.Contains(done, e.ID) {
				done = append(done, e.ID)
				fmt.Fprintln(a.stdout, clean(e.ID))
			}
		}
	default:
		w := a.stdout
		wrap(w, "", fmt.Sprintf("%s: %s, %d known exploited, %d in CISA KEV", v.Name, plural(v.Records, "record"), v.Exploited, v.KEV))
		fmt.Fprintln(w)
		// The day and kind in front, then what it is about and how it stands now.
		for _, e := range feed.Entries {
			line := fmt.Sprintf("%s  %-8s", e.At.UTC().Format(time.DateOnly), clean(e.Kind))
			if e.Facts != nil {
				line += clean(e.ID)
				if e.Facts.Rating != "" {
					line += ", rated " + clean(e.Facts.Rating)
				}
				if e.Facts.Label != "" {
					line += ", risk " + clean(e.Facts.Label)
				}
				if e.Facts.KEVAdded != "" {
					line += ", in CISA KEV"
				}
			}
			fmt.Fprintln(w, line)
			wrap(w, "            ", e.Title)
		}
		if matched > 0 {
			fmt.Fprintln(w)
		}
		if len(feed.Entries) < matched {
			fmt.Fprintf(w, "%d of %d entries; --limit 0 shows all.\n", len(feed.Entries), matched)
		} else {
			fmt.Fprintf(w, "%d of the newest %d entries.\n", matched, total)
		}
		wrap(w, "", "Feed: "+feed.Feed)
		wrap(w, "", fmt.Sprintf("All that is exploited: cvecat search --vendor %q --exploited --year all", clean(v.Name)))
	}
	return exitOK
}

// vendorList prints the vendors, those with the most exploited first.
func (a *app) vendorList(vendors []*site.Vendor, built time.Time, limit int, format string) {
	slices.SortStableFunc(vendors, func(a, b *site.Vendor) int {
		return cmp.Or(cmp.Compare(b.Exploited, a.Exploited), cmp.Compare(b.Records, a.Records), strings.Compare(a.Slug, b.Slug))
	})
	if format == "text" {
		// Those joined into another have the same numbers, and would look like
		// more vendors. Scripts can tell by same_as.
		vendors = slices.DeleteFunc(vendors, func(v *site.Vendor) bool { return v.SameAs != "" })
	}
	total := len(vendors)
	vendors = limited(vendors, limit, format)
	switch format {
	case "json":
		writeJSON(a.stdout, struct {
			Built   time.Time      `json:"generated_at"`
			Total   int            `json:"total"`
			Vendors []*site.Vendor `json:"vendors"`
		}{built, total, vendors})
	case "csv":
		w := csv.NewWriter(a.stdout)
		w.Write([]string{"slug", "name", "records", "exploited", "kev", "same_as"})
		for _, v := range vendors {
			w.Write([]string{cell(v.Slug), cell(v.Name), strconv.Itoa(v.Records), strconv.Itoa(v.Exploited), strconv.Itoa(v.KEV), cell(v.SameAs)})
		}
		w.Flush()
	default:
		const line = "%9v %5v %8v  %s\n"
		fmt.Fprintf(a.stdout, line, "EXPLOITED", "KEV", "RECORDS", "VENDOR")
		for _, v := range vendors {
			fmt.Fprintf(a.stdout, line, v.Exploited, v.KEV, v.Records, clean(v.Name))
		}
		fmt.Fprintf(a.stdout, "\n%d of %d vendors, by known exploited vulnerabilities. Data built %s.\n", len(vendors), total, stamp(built))
	}
}
