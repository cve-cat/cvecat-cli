// Tests of which certificates are trusted, and of what happens when one is
// not.

package fetch

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestNoSystemCerts checks the three cases that decide whether the built-in
// list may be used: no system list, one that exists, and one that cannot be
// read.
func TestNoSystemCerts(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	some := x509.NewCertPool() // any certificate will do, and the test server has one
	some.AddCert(server.Certificate())
	if !noSystemCerts(x509.NewCertPool(), nil) {
		t.Error("an empty list should allow the bundled one")
	}
	if noSystemCerts(some, nil) {
		t.Error("the system's list must win where there is one")
	}
	if noSystemCerts(nil, errors.New("permission denied")) {
		t.Error("an unreadable list must not be replaced")
	}
}

// TestBundledPool checks that the certificates really are in the program.
func TestBundledPool(t *testing.T) {
	if bundledPool().Equal(x509.NewCertPool()) {
		t.Error("no certificates are built in")
	}
}

// TestUntrustedCertificate checks that a certificate that is not trusted fails
// at once: no second try, and no old copy with exit code 0 that would hide it.
func TestUntrustedCertificate(t *testing.T) {
	f := newFakeSite(t)
	dir := t.TempDir()
	mustGet(t, f.client(t, dir), "v1/a.json", `{"n":1}`)
	f.pass(time.Hour)

	// The site is "replaced" by a server whose certificate no list has, while
	// an old copy that could stand in is in the cache.
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	c := f.client(t, dir)
	c.BaseURL = server.URL
	c.Sleep = func(time.Duration) { t.Error("it tried again") }
	_, err := c.Get("v1/a.json")
	var un *Unavailable
	if !errors.As(err, &un) || !strings.Contains(un.Reason, "certificate") || !strings.Contains(un.Reason, "checked against") {
		t.Errorf("got %v", err)
	}
}
