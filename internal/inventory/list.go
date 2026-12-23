// Reading package lists that were made elsewhere, for machines where cvecat
// cannot run or must not be installed.

package inventory

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// ListCommands has, for each package manager, the command whose output Parse
// reads best. For distributions it includes the source packages.
var ListCommands = map[string]string{
	Pacman: `pacman -Q`,
	Dpkg:   `dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n'`,
	RPM:    `rpm -qa --qf '` + rpmFormat + `'`,
	APK:    `cat /lib/apk/db/installed`,
	NPM:    `npm ls --all --json`,
	Pip:    `pip freeze`,
}

// Parse reads the output of a package manager's list command: the one in
// ListCommands or, for dpkg, rpm and apk, the plain form most people know. npm's
// can also be a lock file, and pip's a requirements.txt.
func Parse(manager string, data []byte) (*List, error) {
	list := &List{Manager: manager, Place: "stdin"}
	data = UTF8(data)
	text := string(data)
	switch manager {
	case NPM:
		var err error
		if list.Packages, err = parseNPM(data); err != nil {
			return nil, fmt.Errorf("this is not JSON from npm: %w", err)
		}
	case Pip:
		list.requirements(text)
	case APK:
		// The database itself, which starts with a checksum or a name.
		if strings.HasPrefix(text, "C:") || strings.HasPrefix(text, "P:") {
			for _, f := range stanzas(text, ":") {
				list.add(f["P"], f["V"], f["o"], "")
			}
			break
		}
		for line := range strings.Lines(text) { // apk info -v: "musl-1.2.5-r0"
			name, version := cutNVR(strings.TrimSpace(line))
			list.add(name, version, "", "")
		}
	default:
		for line := range strings.Lines(text) {
			list.addLine(strings.TrimSpace(line))
		}
	}
	// An error message or the list of another tool must not pass for a machine
	// without packages.
	if len(list.Packages) == 0 && len(list.Notes) == 0 {
		return nil, fmt.Errorf("no packages found in it; it should be the output of: %s", ListCommands[manager])
	}
	sortPackages(list.Packages)
	return list, nil
}

// UTF8 returns a text file's content as UTF-8, without a byte order mark. Older
// versions of Windows PowerShell write UTF-16 when output is redirected to a
// file, and put a mark in front of what they pass on.
func UTF8(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return bytes.TrimPrefix(data, []byte("\ufeff"))
	}
	units := make([]uint16, 0, len(data)/2)
	for i := 2; i+1 < len(data); i += 2 { // behind the mark
		units = append(units, order.Uint16(data[i:]))
	}
	return []byte(string(utf16.Decode(units)))
}

// addLine adds a package from one line of pacman, dpkg or rpm.
func (l *List) addLine(line string) {
	if line == "" {
		return
	}
	switch l.Manager {
	case RPM:
		l.addRPM(line)
	case Pacman:
		if f := strings.Fields(line); len(f) >= 2 {
			l.add(f[0], f[1], "", "")
		}
	case Dpkg:
		f := strings.Split(line, "\t")
		// "dpkg -l" prints a table, with "ii" or "hi" for what is installed.
		if len(f) == 1 {
			if f = strings.Fields(line); len(f) < 3 || len(f[0]) != 2 || f[0][1] != 'i' {
				return
			}
			f = f[1:3]
		}
		f = append(f, "", "", "", "") // for the fields that are not there
		if status := f[4]; status != "" && status != "installed" {
			return
		}
		name, _, _ := strings.Cut(f[0], ":") // "libc6:amd64"
		l.add(name, f[1], f[2], f[3])
	}
}
