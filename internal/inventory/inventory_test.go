// Tests of reading package managers. Each builds a small file system of its own
// and fakes the programs, so they run the same on every machine.

package inventory

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeHost returns a machine with the given files, by path from its root, whose
// project folder is /project. programs has what each program prints, by its
// name; any other is not installed.
func fakeHost(t *testing.T, files, programs map[string]string) *Host {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &Host{
		Root: root, Dir: filepath.Join(root, "project"),
		Getenv: func(string) string { return "" },
		Run: func(name string, args ...string) ([]byte, error) {
			// ROOT stands for the folder, which the caller cannot know yet.
			if out, ok := programs[name]; ok {
				return []byte(strings.ReplaceAll(out, "ROOT", root)), nil
			}
			return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
		},
	}
}

// names returns packages in a short form to compare: "name version", and
// "<source version" if there is another source.
func names(packages []Package) string {
	var out []string
	for _, p := range packages {
		s := p.Name + " " + p.Version
		if p.Source != "" && (p.Source != p.Name || p.SourceVersion != p.Version) {
			s += " <" + p.Source + " " + p.SourceVersion
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

const (
	dpkgStatus = `Package: openssh-server
Status: install ok installed
Source: openssh
Version: 1:9.2p1-2+deb12u3
Description: secure shell
 continued: not a field

Package: libdevmapper1.02.1
Status: hold ok installed
Source: lvm2 (2.03.16-2)
Version: 2:1.02.185-2

Package: removed
Status: deinstall ok config-files
Version: 1.0-1
`
	// Two fields per package that matter less come first, as in real files.
	apkInstalled = "C:Q1abc=\nP:libssl3\nV:3.1.4-r5\nT:a: b\no:openssl\n\nC:Q1def=\nP:musl\nV:1.2.5-r0\no:musl\n"
	npmLock3     = `{"lockfileVersion":3,"packages":{"":{"name":"project","version":"1.0.0"},
		"node_modules/vite":{"version":"6.4.3"},"node_modules/a/node_modules/@x/b":{"version":"2.0.0"},
		"node_modules/c/node_modules/vite":{"version":"6.4.3"},"node_modules/alias":{"name":"real","version":"3.0.0"},
		"node_modules/part":{"resolved":"part","link":true},"part":{"version":"1.0.0"}}}`
	npmLock1 = `{"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"odd":{"version":{}}}}`
)

// TestRead reads each package manager from the files or programs it has.
func TestRead(t *testing.T) {
	tests := []struct {
		name, manager   string
		files, programs map[string]string
		want            string // from names, or the start of an error
	}{
		{"pacman", Pacman, map[string]string{
			"var/lib/pacman/local/ALPM_DB_VERSION":  "9",
			"var/lib/pacman/local/libgcc-15-1/desc": "%NAME%\nlibgcc\n\n%VERSION%\n15.2.1-1\n\n%BASE%\ngcc\n\n%DEPENDS%\nglibc\nother\n",
		}, nil, "libgcc 15.2.1-1 <gcc 15.2.1-1"},
		{"dpkg", Dpkg, map[string]string{"var/lib/dpkg/status": dpkgStatus}, nil,
			"libdevmapper1.02.1 2:1.02.185-2 <lvm2 2.03.16-2, openssh-server 1:9.2p1-2+deb12u3 <openssh 1:9.2p1-2+deb12u3"},
		{"distroless", Dpkg, map[string]string{
			"var/lib/dpkg/status.d/base":         "Package: base-files\nVersion: 12.4\n",
			"var/lib/dpkg/status.d/base.md5sums": "0123  etc/x\n",
			"var/lib/dpkg/status.d/tz":           "Package: tzdata\nVersion: 2025b-0\n",
		}, nil, "base-files 12.4, tzdata 2025b-0"},
		{"apk", APK, map[string]string{"lib/apk/db/installed": apkInstalled}, nil, "libssl3 3.1.4-r5 <openssl 3.1.4-r5, musl 1.2.5-r0"},
		{"rpm", RPM, map[string]string{"var/lib/rpm/rpmdb.sqlite": "x"},
			map[string]string{"rpm": "openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\nbash\t0:5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\ngpg-pubkey\t0:1-2\t(none)\n"},
			"bash 5.1.8-9.el9, openssl-libs 1:3.0.7-27.el9 <openssl 1:3.0.7-27.el9"},
		// It must not look like a system without packages.
		{"rpm without the tool", RPM, map[string]string{"var/lib/rpm/Packages.db": "x"}, nil, "error: there is an rpm database"},
		{"rpm on Debian", RPM, map[string]string{"var/lib/rpm/other": "x"}, nil, "error: nothing installed"},
		{"nothing", Dpkg, nil, nil, "error: nothing installed"},

		{"npm project", NPM, map[string]string{"project/package-lock.json": npmLock3}, nil, "@x/b 2.0.0, real 3.0.0, vite 6.4.3"},
		{"old npm project", NPM, map[string]string{"project/package-lock.json": npmLock1}, nil, "a 1.0.0, b 2.0.0"},
		{"broken npm project", NPM, map[string]string{"project/package-lock.json": "{"}, nil, "error: "},
		{"npm global", NPM, map[string]string{
			"g/node_modules/npm/package.json":                    `{"name":"npm","version":"11.0.0"}`,
			"g/node_modules/npm/test/package.json":               `{"name":"test-data","version":"1.0.0"}`,
			"g/node_modules/npm/node_modules/@x/y/package.json":  `{"name":"@x/y","version":"1.2.3"}`,
			"g/node_modules/npm/node_modules/z/lib/package.json": `{"name":"not-a-package","version":"1.0.0"}`,
		}, map[string]string{"npm": "ROOT/g/node_modules\n"}, "@x/y 1.2.3, npm 11.0.0"},

		{"venv before requirements", Pip, map[string]string{
			"project/requirements.txt": "flask==1.0\n",
			"project/.venv/pyvenv.cfg": "",
			"project/.venv/lib/python3.12/site-packages/django-4.2.1.dist-info/METADATA": "Name: Django\nVersion: 4.2.1\n\nName: not this\n",
			"project/.venv/lib/python3.12/site-packages/old.egg-info/PKG-INFO":           "Name: old\r\nVersion: 1.0\r\n",
		}, nil, "Django 4.2.1, old 1.0"},
		{"venv on Windows", Pip, map[string]string{
			"project/venv/pyvenv.cfg":                               "",
			"project/venv/Lib/site-packages/x-1.dist-info/METADATA": "Name: x\nVersion: 1\n",
		}, nil, "x 1"},
		{"requirements", Pip, map[string]string{
			"project/requirements.txt": "# flask==9\nDjango[argon2]==4.2.1 ; python_version > '3'  # why\nflask>=1.0\njinja2==3.*\nurllib3==2.0.7 \\\n    --hash=sha256:00\n-r more.txt\n",
		}, nil, "Django 4.2.1, urllib3 2.0.7"},
		{"pip global", Pip, map[string]string{
			"usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA": "Name: requests\nVersion: 2.31.0\n",
		}, map[string]string{"python3": "ROOT/usr\nROOT/usr/lib/python3.zip\nROOT/usr/lib/python3/dist-packages\n"}, "requests 2.31.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := fakeHost(t, tt.files, tt.programs).Read(tt.manager)
			got := ""
			if err != nil {
				got = "error: " + err.Error()
			} else {
				got = names(list.Packages)
			}
			if got != tt.want && (err == nil || !strings.HasPrefix(tt.want, "error: ") || !strings.HasPrefix(got, tt.want)) {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// TestNotes checks that what could not be judged is said: requirements without
// an exact version, and projects of tools that are not understood.
func TestNotes(t *testing.T) {
	list, err := fakeHost(t, map[string]string{"project/requirements.txt": "flask>=1.0\n-r more.txt\n"}, nil).Read(Pip)
	if err != nil || len(list.Notes) != 2 {
		t.Errorf("requirements: %+v, %v", list, err)
	}
	list, err = fakeHost(t, map[string]string{"project/yarn.lock": ""}, nil).Read(NPM)
	if err != nil || len(list.Notes) != 1 || !strings.Contains(list.Notes[0], "yarn.lock") {
		t.Errorf("yarn: %+v, %v", list, err)
	}
}

// TestDistroPython checks that the distribution's own Python modules are told
// from those a user added, since only the former can have hidden fixes.
func TestDistroPython(t *testing.T) {
	const site = "usr/lib/python3/site-packages/"
	list, err := fakeHost(t, map[string]string{
		site + "a.dist-info/METADATA": "Name: a\nVersion: 1\n", site + "a.dist-info/INSTALLER": "pip\n",
		site + "b.dist-info/METADATA": "Name: b\nVersion: 1\n", site + "b.dist-info/INSTALLER": "rpm\n",
	}, map[string]string{"python3": "ROOT/usr\nROOT/" + site + "\n"}).Read(Pip)
	if err != nil || len(list.Packages) != 2 || list.Packages[0].Distro || !list.Packages[1].Distro {
		t.Errorf("%+v, %v", list, err)
	}
}

// TestParse reads lists from other machines, in the forms people have them.
func TestParse(t *testing.T) {
	tests := []struct{ name, manager, text, want string }{
		{"pacman -Q", Pacman, "openssl 3.4.0-1\nzlib 1:1.3.1-2\n", "openssl 3.4.0-1, zlib 1:1.3.1-2"},
		{"dpkg -l", Dpkg, "Desired=Unknown\n||/ Name Version\n+++-====\nii  libc6:amd64  2.36-9+deb12u4 amd64  GNU C\nrc  gone  1.0-1 amd64  x\n", "libc6 2.36-9+deb12u4"},
		{"dpkg-query -W", Dpkg, "libc6:amd64\t2.36-9\n", "libc6 2.36-9"},
		{"dpkg-query, full", Dpkg, "libc6\t2.36-9\tglibc\t2.36-9\tinstalled\ngone\t1\tgone\t1\tconfig-files\n", "libc6 2.36-9 <glibc 2.36-9"},
		{"rpm -qa", RPM, "openssl-libs-3.0.7-27.el9.x86_64\ngpg-pubkey-1-2\n", "openssl-libs 3.0.7-27.el9"},
		{"rpm, full", RPM, "openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\n", "openssl-libs 1:3.0.7-27.el9 <openssl 1:3.0.7-27.el9"},
		{"apk info -v", APK, "libssl3-3.1.4-r5\n", "libssl3 3.1.4-r5"},
		{"apk database", APK, apkInstalled, "libssl3 3.1.4-r5 <openssl 3.1.4-r5, musl 1.2.5-r0"},
		{"npm ls", NPM, npmLock1, "a 1.0.0, b 2.0.0"},
		{"pip freeze from PowerShell", Pip, "\ufeffDjango==4.2.1\r\n", "Django 4.2.1"},
		{"wrong tool", Dpkg, "bash: dpkg: command not found\n", ""},
		{"empty", RPM, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := Parse(tt.manager, []byte(tt.text))
			if tt.want == "" {
				if err == nil {
					t.Errorf("no error, but %+v", list)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := names(list.Packages); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// TestNamed reads CVE IDs from both kinds of changelogs.
func TestNamed(t *testing.T) {
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	z.Write([]byte("openssl (3.0.2-0ubuntu1.7)\n  * SECURITY UPDATE: X\n    - CVE-2022-3602, CVE-2022-3786\n"))
	z.Close()
	h := fakeHost(t, map[string]string{"usr/share/doc/libssl3/changelog.Debian.gz": zipped.String()},
		map[string]string{"rpm": "- Fix CVE-2023-0286\n"})
	if got := h.Named(Dpkg, Package{Name: "libssl3"}); len(got) != 2 || !got["CVE-2022-3786"] {
		t.Errorf("dpkg: %v", got)
	}
	if got := h.Named(RPM, Package{Name: "openssl", Version: "1:3.0.7-27.el9"}); len(got) != 1 || !got["CVE-2023-0286"] {
		t.Errorf("rpm: %v", got)
	}
}

// TestManager checks the names people use, and that a list command is known for
// each manager, since the error for an unreadable list shows it.
func TestManager(t *testing.T) {
	for name, want := range map[string]string{"apt": Dpkg, "DNF": RPM, "pip": Pip, "brew": ""} {
		if got := Manager(name); got != want {
			t.Errorf("Manager(%q) = %q, want %q", name, got, want)
		}
	}
	if slices.ContainsFunc(Managers, func(m string) bool { return ListCommands[m] == "" }) {
		t.Error("a manager has no list command")
	}
	if _, err := run("cvecat-no-such-program"); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("a missing program: %v", err)
	}
}
