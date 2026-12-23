// Which certificate authorities are trusted, and what to say when a
// certificate is refused. The README describes this under "Certificates"; keep
// the two in step.

package fetch

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// Which certificate authorities a client trusts. These are also the words in
// "cvecat status --format json".
const (
	SystemCerts  = "system"  // the operating system's, or SSL_CERT_FILE and SSL_CERT_DIR
	BundledCerts = "bundled" // Mozilla's list, as packaged by the Go team and built in
)

// trustCerts settles, before any connection, which one list of authorities c
// uses, and notes it in c.Certs. The system's list always wins where there is
// one, because an organization may have removed authorities from it on
// purpose. allowBundled permits the built-in list where there is none.
//
// A certificate that list does not accept is an error: the other list is never
// tried.
func (c *Client) trustCerts(allowBundled bool) {
	system, err := x509.SystemCertPool()
	// Someone who names a list wants that one. If it is empty or misspelled,
	// connections must fail and not fall back to the bundled list. Go reads
	// the same two variables, on every system.
	chosen := os.Getenv("SSL_CERT_FILE") != "" || os.Getenv("SSL_CERT_DIR") != ""
	c.Certs = SystemCerts
	if allowBundled && !chosen && noSystemCerts(system, err) {
		c.Certs = BundledCerts
		c.HTTP.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: bundledPool()}
	}
}

// noSystemCerts reports that the system has no list at all, as in most slim
// container images, given what x509.SystemCertPool returned. A list that
// cannot be read is not that: it is an error for the user to see.
func noSystemCerts(system *x509.CertPool, err error) bool {
	// A pool does not tell its size, but can be compared with an empty one. On
	// Windows and macOS it stands for the system's own verifier, and is never
	// equal.
	return err == nil && system.Equal(x509.NewCertPool())
}

// bundledPool returns the built-in list of authorities.
func bundledPool() *x509.CertPool {
	pool := x509.NewCertPool()
	// Add every authority. Mozilla trusts some only for certificates issued
	// before a certain date; the constraint carries that over.
	for root := range bundle.Roots() {
		cert, err := x509.ParseCertificate(root.Certificate)
		if err != nil {
			continue // trusting one authority fewer is safe
		}
		if root.Constraint == nil {
			pool.AddCert(cert)
		} else {
			pool.AddCertWithConstraint(cert, root.Constraint)
		}
	}
	return pool
}

// isCertError reports whether a request failed because the certificate was not
// accepted: unknown authority, wrong name, expired and so on.
func isCertError(err error) bool {
	var verify *tls.CertificateVerificationError
	return errors.As(err, &verify)
}

// certAdvice returns which list refused a certificate, for the error message.
// It is the first thing to know when fixing it.
func (c *Client) certAdvice() string {
	if c.Certs == BundledCerts {
		return "checked against the certificates built into cvecat, because this system has none"
	}
	return "checked against this system's certificates"
}
