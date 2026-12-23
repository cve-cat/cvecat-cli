// The status command: does cve.cat answer, how fresh is its data, which
// certificates are trusted, and what is in the cache. It is the first thing to
// run when an answer looks wrong.

package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
	"github.com/cve-cat/cvecat-cli/internal/site"
)

// lateBuild is the age at which the site's data counts as late. cve.cat
// rebuilds about every 30 minutes, and suggests alerting past this.
const lateBuild = 2 * time.Hour

// statusReport is the answer in the form --format json writes. Scripts depend
// on its names.
type statusReport struct {
	Site      *site.Status `json:"site"`            // null when cve.cat is unavailable
	CheckedAt *time.Time   `json:"checked_at"`      // when cve.cat last answered; null with Site
	Late      bool         `json:"late"`            // the data is older than lateBuild
	Error     string       `json:"error,omitempty"` // why Site is null
	CacheDir  string       `json:"cache_dir"`       // empty without a cache
	Cached    []fetch.Item `json:"cached"`          // every file in the cache
	Certs     string       `json:"certificates"`    // "system" or "bundled"
}

// status runs the status command with the arguments after its name, and
// returns the exit code. When cve.cat is unavailable it still reports the
// rest, which is what helps to find out why.
func (a *app) status(args []string) int {
	fs := a.flags("status [flags]", "Show whether cve.cat answers, how old its data is, and what is cached.")
	out := formatFlag(fs, "text", "json")
	args, code, done := a.parse(fs, args)
	if done {
		return code
	}
	if len(args) > 0 {
		return a.usageError("status takes no arguments")
	}

	// The report is put together first and printed after, so that text and
	// JSON cannot say different things.
	s := a.connect()
	now := a.fetch.Now() // one time for all the ages below, so that they agree
	var rep statusReport
	st, checked, err := s.Status()
	if err != nil {
		code = a.failed(err)
		rep.Error = err.Error()
	} else {
		rep.Site, rep.CheckedAt = st, &checked
		rep.Late = now.Sub(st.GeneratedAt) > lateBuild
	}
	rep.Cached = a.fetch.Cache.Items()
	rep.Certs = a.fetch.Certs
	if a.fetch.Cache != nil {
		rep.CacheDir = a.fetch.Cache.Dir
	}

	if out.value == "json" {
		enc := json.NewEncoder(a.stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
		return code
	}
	w := a.stdout
	// Everything in this block comes from the site itself.
	if st != nil {
		field(w, "Site", a.fetch.BaseURL+", last asked "+ago(now, checked))
		built := stamp(st.GeneratedAt) + ", " + ago(now, st.GeneratedAt)
		if rep.Late {
			built += " (LATE: it is normally rebuilt every 30 minutes)"
		}
		field(w, "Data built", built)
		field(w, "Records", fmt.Sprintf("%d, of which %d have a reviewed summary", st.Vulnerabilities, st.Summaries))
		heading(w, "Data sources, and when each was last read")
		// One line per data source. A source that stopped working is why some
		// answers can be old while the site itself is fresh. They are sorted
		// because Go's map order is random.
		for _, name := range slices.Sorted(maps.Keys(st.Collectors)) {
			c := st.Collectors[name]
			text := "never"
			if c.LastOK != nil {
				text = ago(now, *c.LastOK)
			}
			if c.LastError != nil {
				text += "; last error: " + *c.LastError
			}
			wrap(w, fmt.Sprintf("  %-14s", clean(name)), text)
		}
		fmt.Fprintln(w)
	}
	certs := "this system's"
	if rep.Certs == fetch.BundledCerts {
		certs = "built into cvecat (this system has none)"
	}
	field(w, "Certificates", certs)
	if rep.CacheDir == "" {
		field(w, "Cache", "none")
		return code
	}
	field(w, "Cache", rep.CacheDir)
	// One line per cached file.
	for _, item := range rep.Cached {
		fmt.Fprintf(w, "  %-28s %9.1f KB  checked %s\n", clean(item.Path), float64(item.Bytes)/1024, ago(now, item.CheckedAt))
	}
	return code
}
