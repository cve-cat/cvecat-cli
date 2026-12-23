// Package site reads cve.cat's public data files and knows what they mean. The
// formats are described at https://cve.cat/feeds/.
//
// This file holds the Site type, single records and what all files have in
// common. record.go has the format of a record, search.go the lists, check.go
// the affected versions, pulse.go the measurements, id.go and link.go the rules
// for IDs and links.
package site

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// BaseURL is the public site. Tests use a server of their own.
const BaseURL = "https://cve.cat"

// Site answers questions from cve.cat's files.
type Site struct {
	Fetch *fetch.Client // downloads and caches the files
	// Warn hears once about each thing the user should know, such as data
	// that comes from an old copy.
	Warn func(string)

	warned map[string]bool // what Warn has heard already
}

// warn passes a message to Warn, unless it is empty or was passed on before.
// One command can read the same old copy more than once.
func (s *Site) warn(msg string) {
	if msg == "" || s.warned[msg] {
		return
	}
	if s.warned == nil {
		s.warned = map[string]bool{}
	}
	s.warned[msg] = true
	s.Warn(msg)
}

// Status returns the site's own status, and when the site last answered.
func (s *Site) Status() (st *Status, checked time.Time, err error) {
	f, err := s.Fetch.Get("status.json")
	if err != nil {
		return nil, time.Time{}, err
	}
	s.warn(f.Warning)
	st = new(Status)
	// status.json has no schema_version to check, so the build time serves as
	// the sign that this is the right file.
	if err := json.Unmarshal(f.Body, st); err != nil || st.GeneratedAt.IsZero() {
		return nil, time.Time{}, unusable(f, err)
	}
	return st, f.CheckedAt, nil
}

// Record returns the full record of a vulnerability. id must come from
// NormalizeID, and may be one of its other names. The error is
// fetch.ErrNotFound when cve.cat has no such record.
func (s *Site) Record(id string) (*Record, error) {
	if !strings.HasPrefix(id, "CVE-") {
		// Most other IDs are another name for a CVE, which has the record. If
		// it is no known alias, id itself is asked for below: some records
		// have no CVE ID.
		if canonical, err := s.alias(id); err != nil {
			return nil, err
		} else if canonical != "" {
			id = canonical
		}
	}
	path := "v1/" + id + ".json"
	f, err := s.Fetch.GetUncertain(path)
	if errors.Is(err, fetch.ErrPaused) || errors.Is(err, fetch.ErrNoState) {
		// Guessing is off, but an ID in an index is known to have a file.
		known, indexErr := s.indexed(id)
		if indexErr != nil {
			return nil, indexErr
		}
		// Get makes no guess here: the file is certain to exist.
		if known {
			f, err = s.Fetch.Get(path)
		}
	}
	if err != nil {
		return nil, err
	}
	s.warn(f.Warning)
	r := new(Record)
	if err := decode(f, r); err != nil {
		return nil, err
	}
	if r.ID == "" {
		return nil, unusable(f, nil)
	}
	r.JSON = bytes.TrimSpace(f.Body) // the file, not r written out again, which would lose fields unknown here
	r.PageURL = s.Fetch.BaseURL + "/" + r.ID + "/"
	r.CheckedAt = f.CheckedAt
	return r, nil
}

// row is the part of a list entry that is needed to look up an ID.
type row struct {
	ID      string   `json:"id"`      // as in the name of the record's file
	Aliases []string `json:"aliases"` // other IDs; only summaries list them
}

// signals returns the vulnerabilities with any sign of exploitation or risk.
func (s *Site) signals() ([]row, error) {
	var doc struct {
		Rows []row `json:"signals"`
	}
	err := s.get("v1/signals.json", &doc)
	return doc.Rows, err
}

// summaries returns the vulnerabilities with a reviewed summary.
func (s *Site) summaries() ([]row, error) {
	var doc struct {
		Rows []row `json:"summaries"`
	}
	err := s.get("v1/index.json", &doc)
	return doc.Rows, err
}

// Headline is a reviewed summary's ID and what it is about.
type Headline struct {
	ID       string `json:"id"`
	Headline string `json:"headline"`
}

// Headlines returns the reviewed summaries, the newest first.
func (s *Site) Headlines() ([]Headline, error) {
	var doc struct {
		Rows []Headline `json:"summaries"`
	}
	err := s.get("v1/index.json", &doc)
	return doc.Rows, err
}

// get reads a version 1 file that always exists into v, and passes on any
// warning about it.
func (s *Site) get(path string, v any) error {
	f, err := s.Fetch.Get(path)
	if err != nil {
		// A list that is gone is a fault of the site. Passed on as it is, it
		// would tell the user that the vulnerability does not exist.
		if errors.Is(err, fetch.ErrNotFound) {
			return &fetch.Unavailable{URL: s.Fetch.BaseURL + "/" + path, Reason: err.Error()}
		}
		return err
	}
	s.warn(f.Warning)
	return decode(f, v)
}

// alias returns the ID of the record that lists id as another name, or "".
// Only records with a summary list theirs in one place; others are not found.
func (s *Site) alias(id string) (string, error) {
	rows, err := s.summaries()
	if err != nil {
		return "", err
	}
	// Look through every alias of every summary: under a thousand entries, so
	// an index would not pay.
	for _, r := range rows {
		for _, a := range r.Aliases {
			if strings.EqualFold(a, id) {
				return r.ID, nil
			}
		}
	}
	return "", nil
}

// indexed reports whether one of the lists has id, which means its record is
// certain to exist.
func (s *Site) indexed(id string) (bool, error) {
	// The lists are given as functions so that the second is only downloaded
	// when the first does not have the ID.
	for _, list := range []func() ([]row, error){s.signals, s.summaries} {
		rows, err := list()
		if err != nil {
			return false, err
		}
		for _, r := range rows {
			if r.ID == id {
				return true, nil
			}
		}
	}
	return false, nil
}

// decode reads a version 1 file into v. Any other version is refused, since
// fields could have changed their meaning. Fields added within version 1 are
// ignored.
func decode(f *fetch.File, v any) error {
	var head struct {
		Version json.RawMessage `json:"schema_version"`
	}
	if err := json.Unmarshal(f.Body, &head); err != nil {
		return unusable(f, err)
	}
	// Pulse files have written the version as a string.
	if v := strings.Trim(string(head.Version), `"`); v != "1" {
		return &fetch.Unavailable{URL: f.URL, Reason: "the file is not in the version 1 format; is there a newer cvecat?"}
	}
	if err := json.Unmarshal(f.Body, v); err != nil {
		return unusable(f, err)
	}
	return nil
}

// unusable returns the error for a file that is not what it should be, with
// err as the detail if there is one. It counts as an outage: there is no
// answer.
func unusable(f *fetch.File, err error) error {
	reason := "the file is not in the expected format"
	if err != nil {
		reason += " (" + err.Error() + ")"
	}
	return &fetch.Unavailable{URL: f.URL, Reason: reason}
}
