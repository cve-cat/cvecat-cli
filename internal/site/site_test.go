// Tests of recognizing IDs and links to exploit code.

package site

import "testing"

// TestNormalizeID checks the ways people write IDs, and that anything else is
// refused, above all what could lead to another path on the site. "" stands
// for "not an ID".
func TestNormalizeID(t *testing.T) {
	for in, want := range map[string]string{
		"CVE-2021-44228":      "CVE-2021-44228",
		"cve-2021-44228":      "CVE-2021-44228",
		" cve 2021 44228 ":    "CVE-2021-44228",
		"2021-44228":          "CVE-2021-44228",
		"ghsa-XGMW-vgg5-rr4v": "GHSA-xgmw-vgg5-rr4v",
		"PYSEC-2021-19":       "PYSEC-2021-19",
		"CVE-2021-1":          "",
		"CVE-21-44228":        "",
		"GHSA-1234":           "",
		"openssl":             "",
		"X-../../status":      "",
		"X-a..b":              "",
		"":                    "",
	} {
		got, ok := NormalizeID(in)
		if ok != (want != "") || ok && got != want {
			t.Errorf("NormalizeID(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

// TestExploitLink checks both directions: exploit code is recognized, and
// advisories and fixes on the same sites are not taken for it.
func TestExploitLink(t *testing.T) {
	for link, want := range map[string]bool{
		"https://example.com/advisory":                         false,
		"https://github.com/acme/widget/security/advisories/1": false,
		"https://github.com/acme/widget/commit/abc":            false,
		"https://github.com/someone/CVE-2099-0001":             true,
		"https://www.exploit-db.com/exploits/1":                true,
		"https://www.rapid7.com/db/modules/exploit/linux/x":    true,
		"https://www.rapid7.com/blog/post/something":           false,
		"javascript:alert(1)":                                  true,
	} {
		if got := ExploitLink(link, nil); got != want {
			t.Errorf("ExploitLink(%q) = %v", link, got)
		}
	}
	if !ExploitLink("https://example.com/", []string{"Exploit"}) {
		t.Error("the exploit tag was ignored")
	}
}
