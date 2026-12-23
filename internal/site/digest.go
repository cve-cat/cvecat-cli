// The weekly digest: which issues there are, and what is in one.

package site

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/cve-cat/cvecat-cli/internal/fetch"
)

// DigestInfo is an issue of the weekly digest, as the list of them has it.
type DigestInfo struct {
	Week    string    `json:"week"` // the day it was sent
	Subject string    `json:"subject"`
	SentAt  time.Time `json:"sent_at"`
	URL     string    `json:"url"`
}

// Digest is an issue of the weekly digest: a snapshot of the day it was sent.
type Digest struct {
	Week    string    `json:"week"`
	Subject string    `json:"subject"`
	SentAt  time.Time `json:"sent_at"`
	URL     string    `json:"url"`
	Entries []struct {
		ID          string   `json:"id"`
		Headline    string   `json:"headline"`
		Rating      string   `json:"bucket"`
		Headliner   bool     `json:"headliner"` // the one the issue leads with
		KEV         bool     `json:"kev"`
		ExploitedBy []string `json:"exploited_by"`
		CVSS        *float64 `json:"cvss"`
		EPSS        *float64 `json:"epss"`
		Risk        *struct {
			Score int    `json:"score"`
			Label string `json:"label"`
		} `json:"risk"`
		TLDR string `json:"tldr"` // of the headliner only
		URL  string `json:"url"`
	} `json:"entries"`
	// JSON is the file as cve.cat serves it.
	JSON json.RawMessage `json:"-"`
}

// ErrNoDigest means that no digest was sent on that day.
var ErrNoDigest = errors.New("no such digest")

// Digests returns the issues of the weekly digest, the newest first.
func (s *Site) Digests() ([]DigestInfo, error) {
	var doc struct {
		Digests []DigestInfo `json:"digests"`
	}
	err := s.get("v1/digest/index.json", &doc)
	return doc.Digests, err
}

// dayOnly matches a day, which is the name of a digest's file.
var dayOnly = regexp.MustCompile(`^\d{4}-\d\d-\d\d$`)

// Digest returns the issue sent on a day, or the newest for "". The error is
// ErrNoDigest if the list has none.
func (s *Site) Digest(week string) (*Digest, error) {
	digests, err := s.Digests()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(digests, func(d DigestInfo) bool { return week == "" || d.Week == week })
	if i < 0 || !dayOnly.MatchString(digests[i].Week) {
		return nil, ErrNoDigest
	}
	path := "v1/digest/" + digests[i].Week + ".json"
	d := new(Digest)
	var raw json.RawMessage
	if err := s.get(path, &raw); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, d); err != nil {
		return nil, &fetch.Unavailable{URL: s.Fetch.BaseURL + "/" + path, Reason: "the file is not in the expected format"}
	}
	d.JSON, d.URL = raw, digests[i].URL
	return d, nil
}
