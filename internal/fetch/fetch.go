// Package fetch downloads cve.cat's public files politely and keeps them in a
// cache on disk.
//
// Every command is a new process, so everything that must hold between runs
// is on disk:
//
//   - A file is not asked for again within its cache lifetime (Cache-Control
//     max-age, and never less than five minutes). After that the request is
//     conditional, so an unchanged file costs a 304.
//   - When cve.cat cannot be reached, a copy checked in the last 48 hours is
//     used, with a warning. Without one the caller gets *Unavailable. A
//     certificate that is not trusted is always *Unavailable, at once: it can
//     mean that something other than cve.cat answered.
//   - cve.cat blocks an address for an hour after 30 "not found" answers in 10
//     minutes. Requests that may not find anything go through GetUncertain,
//     which stops well before that.
package fetch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Limits that keep this program polite, and answers fresh. Scheduled jobs run
// it unattended on many machines, so they are fixed here and not left to
// flags.
const (
	minRefresh = 5 * time.Minute // cve.cat's own max-age; the floor if that is ever lower or missing
	staleLimit = 48 * time.Hour  // old enough to get over a weekend outage, too old to rely on after

	retries    = 2               // after the first attempt
	retryDelay = 2 * time.Second // gets over a brief hiccup without holding up a person for long

	// Past the first few requests of a run, wait between them. cve.cat blocks
	// an address at 600 requests a minute.
	burst = 10
	pace  = 150 * time.Millisecond

	// Far above any file cve.cat publishes; stops a runaway response.
	maxBody = 256 << 20
)

// Reasons for having no file that callers tell apart. The messages are shown
// to the user as they are.
var (
	// ErrNotFound means cve.cat answered that the file does not exist.
	ErrNotFound = errors.New("not found on cve.cat")
	// ErrPaused means GetUncertain made no request, to stay clear of
	// cve.cat's limit on "not found" answers.
	ErrPaused = errors.New("not looked up: too many recent lookups found nothing, " +
		"and cve.cat blocks addresses that do that; try again in 10 minutes")
	// ErrNoState means GetUncertain made no request because it has nowhere to
	// count them.
	ErrNoState = errors.New("not looked up: without a cache folder, lookups that find nothing " +
		"cannot be counted, and cve.cat blocks addresses that make too many")
)

// Unavailable means cve.cat could not be reached or sent something unusable,
// and no recent copy was in the cache. Nothing was learned, so it must never
// be reported as "not found".
type Unavailable struct {
	URL    string
	Reason string // what went wrong, for the user
}

// Error returns the message for the user, with the URL and the reason.
func (e *Unavailable) Error() string {
	return fmt.Sprintf("cve.cat is unavailable: %s: %s", e.URL, e.Reason)
}

// File is one public file, from the site or the cache.
type File struct {
	URL       string    // where it is on the site, for error messages
	Body      []byte    // as cve.cat serves it, uncompressed
	CheckedAt time.Time // when cve.cat last confirmed this content
	Warning   string    // set when an older copy stands in for an unreachable site
}

// Client fetches files below BaseURL. It is for one run of the program and one
// goroutine; whatever must hold between runs is in Cache.
type Client struct {
	BaseURL   string       // without a slash at the end
	UserAgent string       // sent with every request
	HTTP      *http.Client // with the timeouts and certificates set by New
	Cache     *Cache       // nil when there is no usable cache folder
	Certs     string       // SystemCerts or BundledCerts

	// Offline makes Get return the cached copy, however old, and never ask the
	// site. For completion: pressing a key must not cause a request, nor wait.
	Offline bool

	// The clock and the pauses, which tests replace so as not to wait.
	Now   func() time.Time
	Sleep func(time.Duration)

	requests int // made so far in this run, for pacing
}

// New returns a client for the site at baseURL that names itself userAgent.
// cache may be nil. With bundledCerts, certificates built into the program are
// trusted when the system has none.
func New(baseURL, userAgent string, cache *Cache, bundledCerts bool) *Client {
	// A copy of Go's default transport keeps its good defaults, HTTPS_PROXY
	// support included, without changing them for the whole program.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Half of Go's default time to connect: an outage is tried three times,
	// and someone may be waiting.
	transport.DialContext = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	c := &Client{
		BaseURL:   baseURL,
		UserAgent: userAgent,
		HTTP: &http.Client{
			Transport: transport,
			Timeout:   2 * time.Minute, // for a whole download; the largest file is about 5 MB
			// cve.cat's data files never redirect; a redirect is something
			// in between, such as a captive portal.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Cache: cache,
		Now:   time.Now,
		Sleep: time.Sleep,
	}
	c.trustCerts(bundledCerts)
	return c
}

// Get returns the file at path (such as "v1/signals.json"), from the cache
// while that is fresh and otherwise from the site.
//
// Note: the caller is responsible for path being a file that exists. A "not
// found" here is not counted towards the limit; use GetUncertain if in doubt.
func (c *Client) Get(path string) (*File, error) {
	entry := c.Cache.load(path)
	if entry != nil && (c.Offline || c.fresh(entry)) {
		return c.file(path, entry), nil
	}
	if c.Offline {
		return nil, &Unavailable{URL: c.BaseURL + "/" + path, Reason: "it is not in the cache"}
	}
	return c.download(path, entry)
}

// GetUncertain is Get for a file that may not exist, such as the record of an
// ID someone typed. It makes no request, and returns ErrNotFound, when cve.cat
// recently said so already; and none, with ErrPaused or ErrNoState, when it
// could bring the address close to a block.
func (c *Client) GetUncertain(path string) (*File, error) {
	if entry := c.Cache.load(path); entry != nil {
		return c.Get(path) // it existed before, so this is no guess
	}
	if c.Cache == nil {
		return nil, ErrNoState
	}
	if c.Cache.knownMissing(path, c.Now()) {
		return nil, ErrNotFound
	}
	// Count the lookup as a miss up front, and take that back below if it was
	// none. The other way round, runs side by side could pass the limit
	// together.
	found, err := c.Cache.reserveLookup(c.Now())
	if err != nil {
		return nil, err
	}
	f, err := c.download(path, nil)
	if !errors.Is(err, ErrNotFound) {
		found() // or never asked: an outage is not a "not found"
	}
	return f, err
}

// fresh reports whether a cached entry can be used without asking cve.cat.
func (c *Client) fresh(e *entry) bool {
	age := c.Now().Sub(e.CheckedAt)
	// A negative age means the clock was set back: do not trust it.
	return age >= 0 && age < max(minRefresh, time.Duration(e.MaxAge)*time.Second)
}

// file returns the cached entry of path in the form callers get.
func (c *Client) file(path string, e *entry) *File {
	return &File{URL: c.BaseURL + "/" + path, Body: e.body, CheckedAt: e.CheckedAt}
}

// download asks cve.cat for path, trying again where that can help, and caches
// the answer. old is the cached copy, or nil: it makes the request
// conditional, and stands in when the site cannot be reached. The errors are
// ErrNotFound and *Unavailable.
func (c *Client) download(path string, old *entry) (*File, error) {
	reason := ""
	// Try until there is an answer. "Not found" is one; so is a bad
	// certificate, which waiting does not mend.
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			c.Sleep(retryDelay)
		}
		e, retry, err := c.request(path, old)
		if err == nil {
			c.Cache.save(e, e != old) // a 304 returns old itself: only its times are new
			return c.file(path, e), nil
		}
		if errors.Is(err, ErrNotFound) {
			c.Cache.recordMissing(path, c.Now())
			return nil, ErrNotFound
		}
		// Leave at once, past the old copy below: something other than cve.cat
		// may be answering, and using the copy would hide that.
		if isCertError(err) {
			return nil, &Unavailable{URL: c.BaseURL + "/" + path, Reason: err.Error() + " (" + c.certAdvice() + ")"}
		}
		reason = err.Error()
		if !retry {
			break
		}
	}
	// No answer. An old copy is better than nothing, as long as the user is
	// told and it is not too old. A negative age means the clock was set back,
	// so the real age is unknown.
	if old != nil {
		if age := c.Now().Sub(old.CheckedAt); age >= 0 && age <= staleLimit {
			f := c.file(path, old)
			f.Warning = fmt.Sprintf("cve.cat could not be reached (%s); using a copy of %s last checked %s",
				reason, path, old.CheckedAt.UTC().Format("2006-01-02 15:04 UTC"))
			return f, nil
		}
	}
	return nil, &Unavailable{URL: c.BaseURL + "/" + path, Reason: reason}
}

// request makes one request for path. It returns the new entry; on a 304, that
// is old, brought up to date. After an error, retry says whether another
// attempt could go better.
func (c *Client) request(path string, old *entry) (e *entry, retry bool, err error) {
	if c.requests++; c.requests > burst {
		c.Sleep(pace)
	}
	req, err := http.NewRequest(http.MethodGet, c.BaseURL+"/"+path, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	// Go asks for gzip by itself, and always the same way. That matters: the
	// site's ETags differ by encoding.
	if old != nil {
		// Ask only for what changed since the cached copy. An unchanged file
		// then costs an empty 304 answer and not a download.
		if old.ETag != "" {
			req.Header.Set("If-None-Match", old.ETag)
		}
		if old.LastModified != "" {
			req.Header.Set("If-Modified-Since", old.LastModified)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is in the message already
		}
		return nil, true, err
	}
	defer resp.Body.Close()

	// Sort out every answer but a full file.
	switch {
	case resp.StatusCode == http.StatusNotModified && old != nil:
		// The cached copy is still right. Its lifetime starts over.
		old.CheckedAt = c.Now()
		if age, ok := maxAge(resp.Header); ok {
			old.MaxAge = age
		}
		return old, false, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		// Those tend to pass. Other codes, such as 403, will be the same in
		// two seconds.
		retry = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retry, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// One byte past the limit is enough to tell "too large" from "just fits".
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, true, fmt.Errorf("the download broke off: %w", err)
	}
	if len(body) > maxBody {
		return nil, false, errors.New("the response is too large")
	}
	// A captive portal or proxy can answer 200 with a web page of its own.
	// Caching that would break every run until it expires.
	if strings.HasSuffix(path, ".json") && !json.Valid(body) {
		return nil, false, errors.New("the response is not JSON")
	}
	age, _ := maxAge(resp.Header)
	return &entry{
		Path:         path,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		CheckedAt:    c.Now(),
		MaxAge:       age,
		body:         body,
	}, false, nil
}

// maxAge returns the max-age of a Cache-Control header in seconds, and whether
// there is a valid one.
func maxAge(h http.Header) (int, bool) {
	// The header is a list, such as "public, max-age=300".
	for part := range strings.SplitSeq(h.Get("Cache-Control"), ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "max-age="); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				return n, true
			}
		}
	}
	return 0, false
}
