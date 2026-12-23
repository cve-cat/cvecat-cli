// The cache on disk: downloaded files, and the count of lookups that found
// nothing. Several runs may use it at the same time, so files are only ever
// replaced whole, and nothing is locked.

package fetch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// How "not found" answers are limited. The numbers follow from cve.cat's own
// limit, described at the top of fetch.go.
const (
	missingWindow = 10 * time.Minute // cve.cat counts "not found" answers over this long
	missingLimit  = 10               // and blocks at 30; stop far below
	missingMemory = time.Hour        // a new CVE can take about an hour to appear
)

// Cache is a folder of downloaded files. Each has a ".meta" file beside it.
// The "lookups" folder holds empty files whose times are what counts: a ".404"
// file for each file found missing, and a ".try" file for each lookup that
// found nothing or is still in progress.
//
// All methods work on a nil Cache, which holds nothing.
type Cache struct {
	Dir string
	// OnError hears about files that could not be written. The run goes on.
	OnError func(error)
}

// entry is a cached file; its exported fields are the ".meta" file.
type entry struct {
	Path         string    `json:"path"`           // as asked for, such as "v1/index.json"
	ETag         string    `json:"etag,omitempty"` // this and the next make a request conditional
	LastModified string    `json:"last_modified,omitempty"`
	CheckedAt    time.Time `json:"checked_at"` // when cve.cat last confirmed the content
	MaxAge       int       `json:"max_age"`    // seconds it is fresh for, per the site
	SHA256       string    `json:"sha256"`     // of the content, to notice damage

	body []byte // the content, which is a file of its own
}

// DirEnv names the environment variable that moves the cache.
const DirEnv = "CVECAT_CACHE_DIR"

// OpenCache returns the cache, and makes its folder if needed. By default that
// is a folder of the current user's in the system's temporary folder (/tmp,
// %TEMP%). An error means that there is no folder safe to use.
func OpenCache() (*Cache, error) {
	dir := os.Getenv(DirEnv)
	private := dir == "" // a folder the user chose is theirs to protect, or to share
	if private {
		dir = filepath.Join(os.TempDir(), "cvecat"+userSuffix())
	}
	return openCache(dir, private)
}

// openCache does the work of OpenCache in the folder dir. With private, it
// refuses a folder that others could have made or can write to.
func openCache(dir string, private bool) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// MkdirAll is content with a folder that exists already, whoever made it.
	if private {
		// /tmp is shared: someone else could have made the folder first, to
		// feed this user false data. Lstat does not follow links: a link in
		// place of the folder could lead anywhere.
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || !privateToUser(info) {
			return nil, fmt.Errorf("%s is not a folder that only you can write to; remove it, or set %s", dir, DirEnv)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "lookups"), 0o700); err != nil {
		return nil, err
	}
	// Find out now whether files can be written, for one clear warning up
	// front and not one per file. A read-only or full disk passes all of the
	// above.
	probe, err := os.CreateTemp(dir, "probe-*.tmp")
	if err != nil {
		return nil, err
	}
	probe.Close()
	return &Cache{Dir: dir}, os.Remove(probe.Name())
}

// unsafeName matches the characters that some system does not allow in a file
// name, such as ":" on Windows.
var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// fileName returns the name path is cached under, which every OS accepts.
func fileName(path string) string {
	name := strings.ReplaceAll(path, "/", "__")
	// Different paths can become the same name here, so part of a hash of the
	// path keeps them apart.
	if safe := unsafeName.ReplaceAllString(name, "_"); safe != name {
		sum := sha256.Sum256([]byte(path))
		return safe + "-" + hex.EncodeToString(sum[:6])
	}
	return name
}

// load returns the cached copy of path, or nil when there is none or it is
// damaged (for example, half replaced by another run). Being damaged is no
// error: the file is simply downloaded again.
func (c *Cache) load(path string) *entry {
	if c == nil {
		return nil
	}
	file := filepath.Join(c.Dir, fileName(path))
	meta, err := os.ReadFile(file + ".meta")
	if err != nil {
		return nil
	}
	var e entry
	// The path is compared in case two paths share a name after all.
	if json.Unmarshal(meta, &e) != nil || e.Path != path {
		return nil
	}
	if e.body, err = os.ReadFile(file); err != nil || digest(e.body) != e.SHA256 {
		return nil
	}
	return &e
}

// save writes an entry to the cache. Without bodyChanged only the ".meta" file
// is written, which saves rewriting megabytes after each 304. Errors go to
// OnError, since the caller has its answer either way.
func (c *Cache) save(e *entry, bodyChanged bool) {
	if c == nil {
		return
	}
	file := filepath.Join(c.Dir, fileName(e.Path))
	// Content first, then ".meta". A run that reads in between finds that the
	// hash does not match, and downloads the file: slower, but never wrong.
	if bodyChanged {
		e.SHA256 = digest(e.body)
		if err := writeAtomic(file, e.body); err != nil {
			c.report(err)
			return
		}
	}
	meta, err := json.Marshal(e)
	if err == nil {
		err = writeAtomic(file+".meta", meta)
	}
	c.report(err)
}

// Item describes one cached file, for the status command.
type Item struct {
	Path      string    `json:"path"`
	Bytes     int64     `json:"bytes"`
	CheckedAt time.Time `json:"checked_at"`
}

// Items returns the cached files, by path. Files it cannot read are left out.
func (c *Cache) Items() []Item {
	items := []Item{} // not nil, so that JSON output has [] and not null
	if c == nil {
		return items
	}
	files, _ := os.ReadDir(c.Dir) // sorted by name
	// Every cached file has a ".meta" file, so go by those. That skips the
	// "lookups" folder and temporary files.
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".meta") {
			continue
		}
		m := filepath.Join(c.Dir, f.Name())
		data, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		var e entry
		info, err := os.Stat(strings.TrimSuffix(m, ".meta"))
		if err != nil || json.Unmarshal(data, &e) != nil {
			continue
		}
		items = append(items, Item{e.Path, info.Size(), e.CheckedAt})
	}
	return items
}

// missingFile returns the name of the ".404" file for path.
func (c *Cache) missingFile(path string) string {
	return filepath.Join(c.Dir, "lookups", fileName(path)+".404")
}

// recordMissing remembers that cve.cat had no file at path at the time now.
func (c *Cache) recordMissing(path string, now time.Time) {
	if c == nil {
		return
	}
	name := c.missingFile(path)
	err := os.WriteFile(name, nil, 0o600)
	if err == nil {
		// The file's time is the record. Set it, so that it follows the
		// client's clock, which tests move.
		err = os.Chtimes(name, now, now)
	}
	c.report(err)
}

// knownMissing reports whether cve.cat said within missingMemory that path
// does not exist.
func (c *Cache) knownMissing(path string, now time.Time) bool {
	info, err := os.Stat(c.missingFile(path))
	return err == nil && within(now, info.ModTime(), missingMemory)
}

// reserveLookup counts a lookup that may find nothing before it is made, so
// that runs side by side cannot pass the limit together. Call found if it did
// find something; otherwise it stays counted. The error is ErrPaused at the
// limit, or ErrNoState when it cannot be counted.
func (c *Cache) reserveLookup(now time.Time) (found func(), err error) {
	dir := filepath.Join(c.Dir, "lookups")
	// A file of its own per lookup. Creating one is a single step on every OS,
	// where a counter in one file would need a lock.
	mark, err := os.CreateTemp(dir, "*.try")
	if err != nil {
		return nil, ErrNoState
	}
	mark.Close() // it stays empty: that it exists, and its time, is all that counts
	found = func() { os.Remove(mark.Name()) }
	if err := os.Chtimes(mark.Name(), now, now); err != nil {
		found()
		return nil, ErrNoState
	}
	if c.recentLookups(now) > missingLimit { // this one is counted too
		found()
		return nil, ErrPaused
	}
	return found, nil
}

// recentLookups returns how many ".try" files the last ten minutes have, and
// removes files too old to matter. If it cannot tell, it returns a number over
// the limit, to be on the safe side.
func (c *Cache) recentLookups(now time.Time) int {
	dir := filepath.Join(c.Dir, "lookups")
	files, err := os.ReadDir(dir)
	if err != nil {
		return missingLimit + 1
	}
	n := 0
	// Count and clean up in one pass. Nothing else removes old ones.
	for _, f := range files {
		info, err := f.Info()
		if err != nil {
			continue // removed meanwhile
		}
		if strings.HasSuffix(f.Name(), ".try") && within(now, info.ModTime(), missingWindow) {
			n++
		} else if !within(now, info.ModTime(), missingMemory) {
			os.Remove(filepath.Join(dir, f.Name()))
		}
	}
	return n
}

// within reports whether t is less than d before now. A time in the future
// (the clock was set back) counts as now, so that a lookup is counted rather
// than forgotten.
func within(now, t time.Time, d time.Duration) bool { return now.Sub(t) < d }

// report passes an error, if there is one, to OnError, if that is set.
func (c *Cache) report(err error) {
	if err != nil && c.OnError != nil {
		c.OnError(err)
	}
}

// digest returns the SHA-256 of b in hexadecimal.
func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// writeAtomic replaces the file name with one that holds data, in one step, so
// another run never reads half.
func writeAtomic(name string, data []byte) error {
	// In the same folder, because a rename is only one step within one disk.
	tmp, err := os.CreateTemp(filepath.Dir(name), "write-*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	// A full disk may only show when the file is closed, so both errors count.
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	if err != nil {
		os.Remove(tmp.Name())
		// Windows refuses to replace a file another run has open. That run
		// is writing or reading the same content, so nothing is lost.
		if errors.Is(err, fs.ErrPermission) && isWindows {
			return nil
		}
	}
	return err
}
