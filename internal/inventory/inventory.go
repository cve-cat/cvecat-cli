// Package inventory finds out which software is installed, from the package
// managers' own files. It only reads. Tools are run in two cases: rpm, whose
// database has no simple format, and npm and python, to learn where they keep
// global packages.
//
// This file holds what all package managers have in common. system.go reads
// those of Linux distributions, npm.go and pip.go those of the two languages,
// list.go lists that come from other machines, sbom.go those that build tools
// make, and changelog.go which
// vulnerabilities a distribution says it has dealt with.
package inventory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Package is one installed package.
type Package struct {
	Name    string
	Version string // as the package manager writes it
	// Source is the package this one was built from, and SourceVersion its
	// version, where the manager keeps them. Distributions split software into
	// several packages, and this is closer to the name the software has in CVE
	// records: "openssh-server" comes from "openssh".
	Source, SourceVersion string
	Place                 string // where it is installed, if that says more than List.Place
	// Distro means a distribution made it, so fixes may be in it that its
	// version does not show.
	Distro bool
	// PURL is the package URL an SBOM gives, for ecosystems that have no manager
	// here. The others are matched by name.
	PURL string
}

// List is what one package manager has installed in one place.
type List struct {
	Manager  string // one of Managers
	Place    string // a file or folder
	Packages []Package
	Notes    []string // what could not be read, or not be judged
}

// The package managers, by the names used in commands and output.
const (
	Pacman = "pacman"
	Dpkg   = "dpkg"
	RPM    = "rpm"
	APK    = "apk"
	NPM    = "npm"
	Pip    = "pip"
)

// Managers has all package managers, in the order they are read.
var Managers = []string{Pacman, Dpkg, RPM, APK, NPM, Pip}

// aliases has other names that people know the same databases by.
var aliases = map[string]string{
	"apt": Dpkg, "deb": Dpkg, "dnf": RPM, "yum": RPM, "zypper": RPM, "alpm": Pacman, "pypi": Pip, "uv": Pip,
}

// Manager returns the package manager that a name stands for, or "".
func Manager(name string) string {
	name = strings.ToLower(name)
	if slices.Contains(Managers, name) {
		return name
	}
	return aliases[name]
}

// IsDistro reports whether a package manager is that of a distribution, rather
// than of a programming language.
func IsDistro(manager string) bool {
	return manager == Pacman || manager == Dpkg || manager == RPM || manager == APK
}

// ErrNone means that a package manager has nothing installed here, or is not
// in use at all.
var ErrNone = errors.New("nothing installed")

// Host is the machine to look at.
type Host struct {
	Root   string // the file system's root; tests have one of their own
	Dir    string // the project folder, for npm and pip
	Global bool   // skip the project folder, and read what is installed for all
	// Run runs a program and returns what it printed. It must not run one from
	// the current folder, which can be somebody else's project.
	Run func(name string, args ...string) ([]byte, error)
	// Getenv reads the environment.
	Getenv func(string) string
}

// ThisHost returns the machine this program runs on. dir is the project folder.
func ThisHost(dir string, global bool) *Host {
	return &Host{Root: "/", Dir: dir, Global: global, Run: run, Getenv: os.Getenv}
}

// run is Host.Run for the real machine.
func run(name string, args ...string) ([]byte, error) {
	// Note: exec refuses programs found in the current folder by itself, also on
	// Windows, where the system would look there first.
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	// Away from the project folder: npm, for one, takes settings from it.
	cmd.Dir = os.TempDir()
	if home, err := os.UserHomeDir(); err == nil {
		if info, err := os.Stat(home); err == nil && info.IsDir() {
			cmd.Dir = home
		}
	}
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			first, _, _ := strings.Cut(strings.TrimSpace(string(exit.Stderr)), "\n")
			return nil, fmt.Errorf("%s: %w: %s", name, err, first)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// path returns the place of a file on the host, given its absolute path in
// Linux form.
func (h *Host) path(name string) string { return filepath.Join(h.Root, filepath.FromSlash(name)) }

// Read returns what a package manager (one of Managers) has installed. The
// error is ErrNone if that is nothing, and any other if it could not be read.
func (h *Host) Read(manager string) (*List, error) {
	read := map[string]func() (*List, error){
		Pacman: h.pacman, Dpkg: h.dpkg, RPM: h.rpm, APK: h.apk, NPM: h.npm, Pip: h.pip,
	}[manager]
	list, err := read()
	if err != nil {
		return nil, err
	}
	if len(list.Packages) == 0 && len(list.Notes) == 0 {
		return nil, ErrNone
	}
	list.Manager = manager
	sortPackages(list.Packages)
	return list, nil
}

// sortPackages orders packages by name, then version, for the same output every
// time.
func sortPackages(packages []Package) {
	slices.SortStableFunc(packages, func(a, b Package) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})
}

// System returns the name of the operating system as it gives it to people,
// such as "Debian GNU/Linux 13 (trixie)", or "" if there is none.
func (h *Host) System() string {
	data, err := os.ReadFile(h.path("/etc/os-release"))
	if err != nil {
		data, _ = os.ReadFile(h.path("/usr/lib/os-release")) // the place to fall back on, says os-release(5)
	}
	for line := range strings.Lines(string(data)) {
		if name, found := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); found {
			return strings.Trim(name, `"'`)
		}
	}
	return ""
}
