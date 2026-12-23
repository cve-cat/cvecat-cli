// Tests of version comparison. The first table is shared with cve.cat's MCP
// server, so that both give the same answers.

package version

import "testing"

// TestCompare compares pairs under each scheme, in both directions: swapping
// the versions must swap the order, and nothing else.
func TestCompare(t *testing.T) {
	const none = 99 // stands for "cannot be compared"
	tests := []struct {
		scheme, a, b string
		want         int
	}{
		{"generic", "5.4", "5.4.0", 0},
		{"generic", "1.8.20p2", "1.9.14", -1},
		{"generic", "1.9.15p5", "1.9.14", 1},
		{"generic", "1.9.17", "1.9.17p1", none}, // is "p1" a patch or a preview?
		{"generic", "12.0(3)T1", "12.0(3)T2", none},
		{"generic", "v2.10", "2.9", 1},
		{"generic", "", "1.0", none},
		{"semver", "1.0.0-rc.1", "1.0.0", -1},
		{"semver", "2.0-beta9", "2.14.1", -1},
		{"semver", "5.10.230", "5.4", 1},
		{"npm", "1.2.3", "1.2.3", 0},
		{"pep440", "4.2.3", "4.2.17", -1},
		{"pep440", "1.0rc1", "1.0", -1},
		{"pep440", "not a version", "1.0", none},
		{"maven", "2.0-beta9", "2.0", -1},
		{"maven", "2.14.1", "2.15.0", -1},
		{"maven", "1.0.Final", "1.0", 0},
		{"gem", "1.0.0.beta", "1.0.0", -1},
		{"rpm", "1.0~rc1", "1.0", -1},
		{"rpm", "1.0^git1", "1.0", 1},
		{"rpm", "1:1.0", "2.0", 1},
		{"rpm", "1.0a", "1.0.1", -1},
		{"dpkg", "1.0~rc1", "1.0", -1},
		{"dpkg", "1:0.9", "2.0", 1},
		{"dpkg", "1.0-1", "1.0-2", -1},
		{"dpkg", "1.2.3+dfsg", "1.2.3", 1},
		{"no-such-scheme", "1.2", "1.10", -1},

		// Not in the MCP server's tests. The PEP 440 ones are from the order the
		// specification gives, since the rules are written out here.
		{"pep440", "1.0.dev1", "1.0a1", -1},
		{"pep440", "1.0a1.dev1", "1.0a1", -1},
		{"pep440", "1.0", "1.0+local", -1},
		{"pep440", "1.0+local", "1.0.post1", -1},
		{"pep440", "1!1.0", "2.0", 1},
		{"pep440", "1.0-1", "1.0.post1", 0},
		// Longer than any integer type: dates and hashes occur as numbers.
		{"semver", "1.99999999999999999999999", "1.100000000000000000000000", -1},
	}
	for _, tt := range tests {
		for _, sign := range []int{1, -1} {
			a, b := tt.a, tt.b
			if sign < 0 {
				a, b = b, a
			}
			order, ok := Compare(tt.scheme, a, b)
			if ok != (tt.want != none) || ok && order != sign*tt.want {
				t.Errorf("Compare(%q, %q, %q) = %d, %v; want %d", tt.scheme, a, b, order, ok, sign*tt.want)
			}
		}
	}
}

// TestAtMost checks upper bounds that name a whole branch.
func TestAtMost(t *testing.T) {
	tests := []struct {
		scheme, version, bound string
		yes, ok                bool
	}{
		{"semver", "5.10.300", "5.10.*", true, true},
		{"semver", "5.11.1", "5.10.*", false, true},
		{"semver", "5.9", "5.10.*", true, true},
		{"semver", "5.1", "5.10.*", true, true}, // not on the branch because of a common start
		{"generic", "1.9.17p2", "1.9.17p1", false, false},
	}
	for _, tt := range tests {
		if yes, ok := AtMost(tt.scheme, tt.version, tt.bound); ok != tt.ok || ok && yes != tt.yes {
			t.Errorf("AtMost(%q, %q, %q) = %v, %v", tt.scheme, tt.version, tt.bound, yes, ok)
		}
	}
}

// TestUpstream checks what is cut off a package's version, per manager.
func TestUpstream(t *testing.T) {
	tests := []struct{ manager, version, want string }{
		{Deb, "1:2.36.1+dfsg-1", "2.36.1"},
		{Deb, "1.8.20p2-1+deb9u1", "1.8.20p2"},
		{Deb, "3.0.2-0ubuntu1.10", "3.0.2"},
		{Deb, "5.2.15", "5.2.15"},
		{RPM, "1:3.0.7-27.el9", "3.0.7"},
		{APK, "3.1.4-r5", "3.1.4"},
		{Pacman, "1:3.4.0-2", "3.4.0"},
		{"npm", "1.0.0-rc.1", "1.0.0-rc.1"}, // not a distribution: a pre-release
	}
	for _, tt := range tests {
		if got := Upstream(tt.manager, tt.version); got != tt.want {
			t.Errorf("Upstream(%q, %q) = %q, want %q", tt.manager, tt.version, got, tt.want)
		}
	}
}
