// Tests of downloading, caching and the limit on lookups, against a fake site
// with a clock of its own. Every client a test makes stands for a new run of
// the program over the same cache folder.

package fetch

import (
	"compress/gzip"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSite is a stand-in for cve.cat with a clock the test moves.
type fakeSite struct {
	*httptest.Server
	mu       sync.Mutex // guards now, body and status, which the server reads from other goroutines
	now      time.Time
	body     string       // of every file but "v1/missing*"; its ETag follows it
	status   int          // when set, the answer to everything
	requests atomic.Int32 // received so far
	last304  atomic.Bool  // the latest answer was "not modified"
}

// newFakeSite starts a fake site, which stops when the test ends. Like the
// real one it compresses, marks its ETags as such, and sends a lifetime of
// five minutes.
func newFakeSite(t *testing.T) *fakeSite {
	f := &fakeSite{now: time.Now(), body: `{"n":1}`}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests.Add(1)
		f.last304.Store(false)
		etag := fmt.Sprintf(`"%s-gzip"`, digest([]byte(f.body))[:8])
		// In order: an outage, a missing file, an unchanged file, and a full
		// answer.
		switch {
		case f.status != 0:
			w.WriteHeader(f.status)
		case strings.HasPrefix(r.URL.Path, "/v1/missing"):
			w.WriteHeader(http.StatusNotFound)
		case r.Header.Get("If-None-Match") == etag:
			f.last304.Store(true)
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", etag)
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			z.Write([]byte(f.body))
			z.Close()
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// set runs change, which may alter the site's fields, while no request is
// being answered.
func (f *fakeSite) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// pass moves the clock forward by d.
func (f *fakeSite) pass(d time.Duration) { f.set(func() { f.now = f.now.Add(d) }) }

// client returns a client of the site: a new run of the program over the cache
// folder dir. A cache error fails the test, as none is expected.
func (f *fakeSite) client(t *testing.T, dir string) *Client {
	t.Helper()
	cache, err := openCache(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	cache.OnError = func(err error) { t.Errorf("cache: %v", err) }
	c := New(f.URL, "test", cache, true)
	c.Now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
	c.Sleep = func(time.Duration) {}
	return c
}

// wantRequests checks how many requests the site has received since it
// started.
func (f *fakeSite) wantRequests(t *testing.T, want int32) {
	t.Helper()
	if got := f.requests.Load(); got != want {
		t.Errorf("%d requests made, want %d", got, want)
	}
}

// mustGet gets the file at path through c, checks that its content is want,
// and returns it.
func mustGet(t *testing.T, c *Client, path, want string) *File {
	t.Helper()
	f, err := c.Get(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Body) != want {
		t.Errorf("got %q, want %q", f.Body, want)
	}
	return f
}

// TestCacheAcrossRuns follows one file through its life in the cache: fresh,
// checked and unchanged, fresh again, and changed.
func TestCacheAcrossRuns(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.wantRequests(t, 1)

	f.pass(4 * time.Minute)
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.wantRequests(t, 1) // fresh: not asked again

	f.pass(2 * time.Minute)
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.wantRequests(t, 2)
	if !f.last304.Load() {
		t.Error("the second request was not answered 304")
	}

	f.pass(4 * time.Minute)
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.wantRequests(t, 2) // the 304 made it fresh again

	f.pass(2 * time.Minute)
	f.set(func() { f.body = `{"n":2}` })
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":2}`)
	f.wantRequests(t, 3)
}

// TestDamagedCacheIsDownloadedAgain changes a cached file behind the program's
// back. It is still within its lifetime, so only the hash can give it away.
func TestDamagedCacheIsDownloadedAgain(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	if err := os.WriteFile(filepath.Join(dir, "v1__a.json"), []byte(`{"n":666}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.wantRequests(t, 2)
}

// TestOutage checks that an old copy stands in for a site that is down, with a
// warning, until it is 48 hours old.
func TestOutage(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.set(func() { f.status = 503 })

	f.pass(47 * time.Hour)
	if got := mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`); !strings.Contains(got.Warning, "HTTP 503") {
		t.Errorf("warning %q does not say what happened", got.Warning)
	}
	f.wantRequests(t, 1+3) // it tried three times

	f.pass(2 * time.Hour) // 49 hours: too old to stand in
	var un *Unavailable
	if _, err := f.client(t, dir).Get("v1/a.json"); !errors.As(err, &un) {
		t.Errorf("got %v, want Unavailable", err)
	}
}

// TestUnusableAnswersAreNotCached has a captive portal answer with a page of
// its own. The next run must get the real file.
func TestUnusableAnswersAreNotCached(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	f.set(func() { f.body = "<html>Sign in to the Wi-Fi</html>" })
	var un *Unavailable
	if _, err := f.client(t, dir).Get("v1/a.json"); !errors.As(err, &un) {
		t.Fatalf("got %v, want Unavailable", err)
	}
	f.set(func() { f.body = `{"n":1}` })
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
}

// TestMissingIsRemembered checks that asking again for a missing file costs no
// request for an hour, and does after that, as the CVE may be published by
// then.
func TestMissingIsRemembered(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	for range 3 {
		if _, err := f.client(t, dir).GetUncertain("v1/missing.json"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
	}
	f.wantRequests(t, 1)
	f.pass(61 * time.Minute)
	f.client(t, dir).GetUncertain("v1/missing.json")
	f.wantRequests(t, 2)
}

// TestLookupsPause reaches the limit on lookups and checks that further
// guesses are refused, that cached files still work, and that it is over after
// ten minutes.
func TestLookupsPause(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	mustGet(t, f.client(t, dir), "v1/cached.json", `{"n":1}`)
	for i := range missingLimit {
		if _, err := f.client(t, dir).GetUncertain(fmt.Sprintf("v1/missing-%d.json", i)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("lookup %d: got %v, want ErrNotFound", i, err)
		}
	}
	f.wantRequests(t, 1+missingLimit)
	if _, err := f.client(t, dir).GetUncertain("v1/b.json"); !errors.Is(err, ErrPaused) {
		t.Errorf("got %v, want ErrPaused", err)
	}
	if _, err := f.client(t, dir).GetUncertain("v1/cached.json"); err != nil {
		t.Errorf("a file in the cache was refused: %v", err)
	}
	f.wantRequests(t, 1+missingLimit)

	f.pass(11 * time.Minute)
	if _, err := f.client(t, dir).GetUncertain("v1/b.json"); err != nil {
		t.Errorf("still paused after 11 minutes: %v", err)
	}
}

// TestLookupsPauseAcrossParallelRuns checks that runs side by side (xargs -P)
// do not pass the limit together. An earlier version let one too many through.
func TestLookupsPauseAcrossParallelRuns(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	var wg sync.WaitGroup
	// Fifty runs that start at the same time, each asking for another missing
	// file.
	for i := range 50 {
		c := f.client(t, dir)
		wg.Go(func() { c.GetUncertain(fmt.Sprintf("v1/missing-%d.json", i)) })
	}
	wg.Wait()
	if got := f.requests.Load(); got > missingLimit {
		t.Errorf("%d requests made, want at most %d", got, missingLimit)
	}
}

// TestFoundLookupsAreNotCounted checks that only misses count, or looking up a
// list of real CVEs would stop after ten.
func TestFoundLookupsAreNotCounted(t *testing.T) {
	f, dir := newFakeSite(t), t.TempDir()
	for i := range 2 * missingLimit {
		if _, err := f.client(t, dir).GetUncertain(fmt.Sprintf("v1/found-%d.json", i)); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
}

// TestWithoutCache checks that known files still work without a cache folder,
// but guesses do not: there is nowhere to count them.
func TestWithoutCache(t *testing.T) {
	f := newFakeSite(t)
	c := New(f.URL, "test", nil, true)
	mustGet(t, c, "v1/a.json", `{"n":1}`)
	if _, err := c.GetUncertain("v1/b.json"); !errors.Is(err, ErrNoState) {
		t.Errorf("got %v, want ErrNoState", err)
	}
	f.wantRequests(t, 1)
}

// TestFileNamesDoNotCollide checks two paths that become the same once the
// characters Windows refuses are replaced.
func TestFileNamesDoNotCollide(t *testing.T) {
	a, b := fileName("v1/X-a:b.json"), fileName("v1/X-a_b.json")
	if a == b || strings.Contains(a, ":") {
		t.Errorf("%q and %q", a, b)
	}
}
