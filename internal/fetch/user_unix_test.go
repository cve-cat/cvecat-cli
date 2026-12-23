//go:build unix

// Tests of the check that the cache folder is the user's own. Windows needs no
// such check.

package fetch

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSharedFolderIsRefused checks that in a shared /tmp, a folder others can
// write to, or a link, is refused. Either would let another user feed this one
// false data.
func TestSharedFolderIsRefused(t *testing.T) {
	base := t.TempDir()
	good := filepath.Join(base, "good")
	if _, err := openCache(good, true); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	// Mkdir alone is not enough: the umask takes away the write permission.
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{link, open} {
		if _, err := openCache(dir, true); err == nil {
			t.Errorf("%s was accepted", dir)
		}
	}
}
