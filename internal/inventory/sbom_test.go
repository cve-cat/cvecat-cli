// Tests of reading SBOMs.

package inventory

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestParseSBOM checks that both formats give the same packages, each under the
// name CVE records are likely to use, and leave out what is no package.
func TestParseSBOM(t *testing.T) {
	const cyclone = `{"bomFormat":"CycloneDX","metadata":{"component":{"name":"the-image","version":"1"}},"components":[
		{"type":"operating-system","name":"debian","version":"12"},
		{"type":"file","name":"/etc/passwd","version":"1"},
		{"type":"library","name":"libssl3","version":"3.0.2-1","purl":"pkg:deb/debian/libssl3@3.0.2-1?arch=amd64&upstream=openssl"},
		{"type":"library","group":"@babel","name":"core","version":"7.0.0","purl":"pkg:npm/%40babel/core@7.0.0"},
		{"type":"library","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","components":[
			{"type":"library","name":"Django","purl":"pkg:pypi/django@4.2"}]},
		{"type":"library","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{"type":"library","name":"busybox","version":"1.36"},
		{"type":"library","name":"mystery"}]}`
	const spdx = `{"spdxVersion":"SPDX-2.3","relationships":[{"relationshipType":"DESCRIBES","relatedSpdxElement":"root"}],"packages":[
		{"SPDXID":"root","name":"the-image","versionInfo":"1"},
		{"SPDXID":"a","name":"libssl3","versionInfo":"3.0.2-1","externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:x"},
			{"referenceType":"purl","referenceLocator":"pkg:deb/debian/libssl3@3.0.2-1?upstream=openssl"}]},
		{"SPDXID":"b","name":"@babel/core","versionInfo":"7.0.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/%40babel/core@7.0.0"}]},
		{"SPDXID":"c","name":"log4j-core","versionInfo":"2.14.1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]},
		{"SPDXID":"d","name":"Django","versionInfo":"4.2","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/django@4.2"}]},
		{"SPDXID":"e","name":"busybox","versionInfo":"1.36"},
		{"SPDXID":"f","name":"mystery","versionInfo":"NOASSERTION"}]}`
	const want = "dpkg libssl3 3.0.2-1 from openssl; generic busybox 1.36 from ; maven org.apache.logging.log4j:log4j-core 2.14.1 from ; " +
		"npm @babel/core 7.0.0 from ; pip Django 4.2 from "
	for name, data := range map[string]string{"CycloneDX": cyclone, "SPDX": spdx} {
		lists, err := ParseSBOM([]byte(data), "file")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, list := range lists {
			for _, p := range list.Packages {
				got = append(got, fmt.Sprintf("%s %s %s from %s", list.Manager, p.Name, p.Version, p.Source))
			}
		}
		if strings.Join(got, "; ") != want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, strings.Join(got, "; "), want)
		}
		if len(lists[0].Notes) != 1 { // about "mystery"
			t.Errorf("%s: notes %q", name, lists[0].Notes)
		}
	}
}

// TestParseSBOMSourceRPM checks that rpm's source packages are found under their
// names, although Syft gives the names of the files, and that keys are left out.
func TestParseSBOMSourceRPM(t *testing.T) {
	lists, err := ParseSBOM([]byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"library","name":"openssl-libs","version":"1:3.5.9-1.el10","purl":"pkg:rpm/rocky/openssl-libs@3.5.9-1.el10?epoch=1&upstream=openssl-3.5.9-1.el10.src.rpm"},
		{"type":"library","name":"gpg-pubkey","version":"6fedfc85-682a5b01","purl":"pkg:rpm/rocky/gpg-pubkey@6fedfc85-682a5b01"}]}`), "file")
	if err != nil || len(lists) != 1 || len(lists[0].Packages) != 1 || lists[0].Packages[0].Source != "openssl" {
		t.Errorf("%v, got %+v", err, lists)
	}
}

// TestParseSBOMRefuses checks that other files, and SBOMs with nothing to check,
// are errors: they must not pass for software without vulnerabilities.
func TestParseSBOMRefuses(t *testing.T) {
	for _, data := range []string{"", "<bom/>", "{}", "[]", `{"matches":[]}`} {
		if _, err := ParseSBOM([]byte(data), "file"); !errors.Is(err, ErrNotSBOM) {
			t.Errorf("%q: %v", data, err)
		}
	}
	if _, err := ParseSBOM([]byte(`{"bomFormat":"CycloneDX"}`), "file"); err == nil {
		t.Error("an empty SBOM was accepted")
	}
}
