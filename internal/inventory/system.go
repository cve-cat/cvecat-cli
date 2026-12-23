// Reading the package managers of Linux distributions. The databases of pacman,
// dpkg and apk are plain text, so they are read directly, which also works in
// images that leave the tools out.

package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// noneIfMissing turns "no such file" into ErrNone, and leaves other errors as
// they are: a database that exists but cannot be read is a failure.
func noneIfMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNone
	}
	return err
}

// pacman reads the database of Arch Linux and its relatives: a folder per
// package, with a file "desc" of "%FIELD%" lines, each followed by its values
// and a blank line.
func (h *Host) pacman() (*List, error) {
	list := &List{Place: h.path("/var/lib/pacman/local")}
	dirs, err := os.ReadDir(list.Place)
	if err != nil {
		return nil, noneIfMissing(err)
	}
	for _, dir := range dirs {
		if !dir.IsDir() { // the file ALPM_DB_VERSION
			continue
		}
		data, err := os.ReadFile(filepath.Join(list.Place, dir.Name(), "desc"))
		if err != nil {
			return nil, err
		}
		fields, name := map[string]string{}, ""
		// Keep the first value of each field, as those needed have only one.
		for line := range strings.Lines(string(data)) {
			line = strings.TrimSpace(line)
			if len(line) > 2 && line[0] == '%' && line[len(line)-1] == '%' {
				name = line
			} else if fields[name] == "" {
				fields[name] = line
			}
		}
		list.add(fields["%NAME%"], fields["%VERSION%"], fields["%BASE%"], "")
	}
	return list, nil
}

// add adds a distribution's package to the list. source and its version can be
// "", for the same as the package itself. A package without a name or a version
// is left out; the databases have such stanzas for removed ones.
func (l *List) add(name, version, source, sourceVersion string) {
	if name == "" || version == "" {
		return
	}
	if source == "" {
		source = name
	}
	if sourceVersion == "" {
		sourceVersion = version
	}
	l.Packages = append(l.Packages, Package{Name: name, Version: version, Source: source, SourceVersion: sourceVersion, Distro: true})
}

// dpkg reads the database of Debian, Ubuntu and their relatives. "Distroless"
// images have the same format in a folder, one file per package.
func (h *Host) dpkg() (*List, error) {
	list := &List{Place: h.path("/var/lib/dpkg/status")}
	data, err := os.ReadFile(list.Place)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	files, _ := filepath.Glob(h.path("/var/lib/dpkg/status.d/*"))
	for _, name := range files {
		if strings.HasSuffix(name, ".md5sums") {
			continue
		}
		more, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		data = append(append(data, "\n\n"...), more...)
	}
	for _, f := range stanzas(string(data), ": ") {
		// "deinstall ok config-files" is a removed package that left its
		// settings. Distroless images have no status at all.
		if status := f["Status"]; status != "" && !strings.HasSuffix(status, " installed") {
			continue
		}
		// "Source: glibc (2.36-9)", with the version only if it is another one.
		source, version, _ := strings.Cut(f["Source"], " ")
		list.add(f["Package"], f["Version"], source, strings.Trim(version, "()"))
	}
	return list, nil
}

// stanzas reads blocks of "Name: value" lines with blank lines between them, and
// returns the fields of each. sep is what separates name and value. Lines that
// continue a value are left out.
func stanzas(text, sep string) []map[string]string {
	var all []map[string]string
	fields := map[string]string{}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(fields) > 0 {
				all = append(all, fields)
				fields = map[string]string{}
			}
			continue
		}
		if name, value, found := strings.Cut(line, sep); found && line[0] != ' ' && line[0] != '\t' {
			fields[name] = strings.TrimSpace(value)
		}
	}
	if len(fields) > 0 {
		all = append(all, fields)
	}
	return all
}

// apk reads the database of Alpine and Wolfi. Its field names have one letter:
// P is the package, V the version and o the source ("origin").
func (h *Host) apk() (*List, error) {
	var data []byte
	list := &List{}
	// The newer place first; systems with both have a link between them.
	for _, name := range []string{"/usr/lib/apk/db/installed", "/lib/apk/db/installed"} {
		var err error
		list.Place = h.path(name)
		if data, err = os.ReadFile(list.Place); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	for _, f := range stanzas(string(data), ":") {
		list.add(f["P"], f["V"], f["o"], "")
	}
	return list, nil
}

// rpmFormat asks rpm for the fields rpmLines reads. EPOCHNUM is 0 where EPOCH
// would be "(none)".
const rpmFormat = `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n`

// rpm asks the rpm tool what is installed on Fedora, Red Hat, SUSE and their
// relatives. The database is only looked for, so that a system with one but
// without the tool is not taken for one without packages.
func (h *Host) rpm() (*List, error) {
	list := &List{}
	// Where the database is, on newer and on older systems. rpm creates an empty
	// folder where it was only installed as a tool, as on Debian.
	for _, dir := range []string{"/usr/lib/sysimage/rpm", "/var/lib/rpm"} {
		files, _ := filepath.Glob(filepath.Join(h.path(dir), "*ackages*")) // Packages, Packages.db or rpmdb.sqlite
		more, _ := filepath.Glob(filepath.Join(h.path(dir), "rpmdb.sqlite"))
		if len(files)+len(more) > 0 {
			list.Place = h.path(dir)
			break
		}
	}
	if list.Place == "" {
		return nil, ErrNone
	}
	out, err := h.Run("rpm", "-qa", "--qf", rpmFormat)
	if errors.Is(err, exec.ErrNotFound) {
		return nil, fmt.Errorf("there is an rpm database in %s, but no rpm tool to read it with", list.Place)
	} else if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(out)) {
		list.addRPM(strings.TrimSpace(line))
	}
	return list, nil
}

// addRPM adds a package from a line in rpmFormat, or from one that a plain
// "rpm -qa" prints, such as "openssl-libs-3.0.7-27.el9.x86_64".
func (l *List) addRPM(line string) {
	name, rest, tabs := strings.Cut(line, "\t")
	version, source, _ := strings.Cut(rest, "\t")
	if !tabs {
		// Cut the architecture, then the last two parts: no version or release
		// can have a dash.
		if i := strings.LastIndex(line, "."); i > 0 {
			line = line[:i]
		}
		name, version = cutNVR(line)
	}
	if name == rpmKey {
		return
	}
	source, _ = cutNVR(strings.TrimSuffix(source, ".src.rpm"))
	l.add(name, strings.TrimPrefix(version, "0:"), source, "")
}

// rpmKey is what rpm calls a signing key, which it keeps as if it were a package.
const rpmKey = "gpg-pubkey"

// cutNVR splits rpm's "name-version-release" into the name, and the version with
// its release. It returns "" twice for anything else.
func cutNVR(s string) (name, version string) {
	i := strings.LastIndex(s, "-")
	if i < 0 {
		return "", ""
	}
	if i = strings.LastIndex(s[:i], "-"); i < 0 {
		return "", ""
	}
	return s[:i], s[i+1:]
}
