// Reading Python packages: those of a project, from its virtual environment or
// requirements.txt, or those installed for the whole system.

package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// venvs are the usual names of a virtual environment in a project folder.
var venvs = []string{".venv", "venv", "env"}

// pip returns the packages of the project in h.Dir, or those installed for the
// system if there is no project or h.Global asks for them. A virtual
// environment comes before requirements.txt, as it has what is really installed.
func (h *Host) pip() (*List, error) {
	if h.Global {
		return h.pipGlobal()
	}
	var dirs []string
	for _, name := range venvs {
		dirs = append(dirs, filepath.Join(h.Dir, name))
	}
	if active := h.Getenv("VIRTUAL_ENV"); active != "" {
		dirs = append(dirs, active)
	}
	for _, dir := range dirs {
		if _, err := os.Stat(filepath.Join(dir, "pyvenv.cfg")); err != nil {
			continue
		}
		var sites []string
		// Linux and macOS, then Windows.
		for _, pattern := range []string{"lib/python*/site-packages", "Lib/site-packages"} {
			found, _ := filepath.Glob(filepath.Join(globEscape(dir), filepath.FromSlash(pattern)))
			sites = append(sites, found...)
		}
		return sitePackages(dir, sites, false)
	}
	path := filepath.Join(h.Dir, "requirements.txt")
	data, err := os.ReadFile(path)
	if err == nil {
		list := &List{Place: path}
		list.requirements(string(data))
		return list, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	list, err := h.pipGlobal()
	// As in npm: say so if this is a project whose files are not understood.
	for _, name := range []string{"uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock"} {
		if _, statErr := os.Stat(filepath.Join(h.Dir, name)); statErr == nil {
			if err != nil {
				list, err = &List{}, nil
			}
			list.Notes = append(list.Notes, name+" cannot be read yet, so this project's packages were not checked")
		}
	}
	return list, err
}

// globEscape returns a path for use in a pattern, with the characters that have
// a meaning there taken literally. Windows has no way to do that; the folder is
// then not found if its name has such characters.
func globEscape(path string) string {
	if filepath.Separator == '\\' {
		return path
	}
	return regexp.MustCompile(`[*?\[\\]`).ReplaceAllString(path, `\$0`)
}

// pythonPath makes Python print the folders it loads packages from, one a line:
// first the one Python itself is in, then those of the system and the user's own.
const pythonPath = `import site, sys; print("\n".join([sys.prefix] + sys.path + [site.getusersitepackages()]))`

// pipGlobal returns the packages installed outside of virtual environments.
func (h *Host) pipGlobal() (*List, error) {
	// Windows has "python", and a "python3" that may only open a shop.
	for _, name := range []string{"python3", "python"} {
		out, err := h.Run(name, "-I", "-c", pythonPath) // -I: no code from the current folder
		if err != nil {
			continue
		}
		prefix, folders, _ := strings.Cut(string(out), "\n")
		var sites []string
		for line := range strings.Lines(folders) {
			dir := strings.TrimSpace(line)
			if filepath.IsAbs(dir) && !slices.Contains(sites, dir) {
				sites = append(sites, dir)
			}
		}
		return sitePackages(strings.TrimSpace(prefix)+" (Python)", sites, true)
	}
	return nil, ErrNone
}

// installers are the tools a user installs Python packages with, as they write
// their name into a package. A system-wide package from anything else is the
// distribution's.
var installers = []string{"pip", "uv", "poetry", "pdm", "conda", "pipx"}

// sitePackages returns the packages in folders that Python loads them from.
// place is what to call them together. global means they are the system's.
func sitePackages(place string, sites []string, global bool) (*List, error) {
	list := &List{Place: place}
	for _, site := range sites {
		entries, err := os.ReadDir(site)
		if errors.Is(err, fs.ErrNotExist) || err == nil && len(entries) == 0 {
			continue
		} else if err != nil {
			// Python's path can hold zip files, which have no packages of pip's.
			if info, statErr := os.Stat(site); statErr == nil && !info.IsDir() {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			// Each package has a folder, or in an old form a file, with a text in
			// the form of mail headers. Take the first that is there.
			dir, header := filepath.Join(site, e.Name()), []byte(nil)
			switch filepath.Ext(e.Name()) {
			case ".dist-info":
				header, err = os.ReadFile(filepath.Join(dir, "METADATA"))
			case ".egg-info":
				if header, err = os.ReadFile(filepath.Join(dir, "PKG-INFO")); err != nil {
					header, err = os.ReadFile(dir)
				}
			default:
				continue
			}
			if err != nil {
				list.Notes = append(list.Notes, "could not read "+dir)
				continue
			}
			// The first blank line ends the headers. A description follows.
			text, _, _ := strings.Cut(strings.ReplaceAll(string(header), "\r\n", "\n"), "\n\n")
			fields := map[string]string{}
			for _, f := range stanzas(text, ": ") {
				fields = f
			}
			if fields["Name"] == "" || fields["Version"] == "" {
				list.Notes = append(list.Notes, dir+" does not say what it is")
				continue
			}
			installer, _ := os.ReadFile(filepath.Join(dir, "INSTALLER"))
			list.Packages = append(list.Packages, Package{
				Name: fields["Name"], Version: fields["Version"], Place: site,
				Distro: global && !slices.Contains(installers, strings.ToLower(strings.TrimSpace(string(installer)))),
			})
		}
	}
	return list, nil
}

// pinned matches a requirement for exactly one version: "Django[argon2]==4.2.1".
// "==4.2.*" is not one.
var pinned = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s,;*]+)\s*(?:$|[;\\]|--)`)

// requirements adds the packages of a requirements.txt, or of what "pip freeze"
// prints. Only those with an exact version can be checked; the others are
// counted in a note.
func (l *List) requirements(text string) {
	loose := 0
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(" "+line, " #") // the space makes this cut whole-line comments too
		line = strings.TrimSpace(line)
		switch m := pinned.FindStringSubmatch(line); {
		case m != nil:
			l.Packages = append(l.Packages, Package{Name: m[1], Version: m[2]})
		case strings.HasPrefix(line, "-r"), strings.HasPrefix(line, "--requirement"):
			l.Notes = append(l.Notes, "other files are not followed: "+line)
		case line != "" && line[0] != '-': // the rest with a dash are options, and hashes
			loose++
		case strings.HasPrefix(line, "-e"):
			loose++
		}
	}
	if loose > 0 {
		l.Notes = append(l.Notes, fmt.Sprintf("%d of the requirements have no exact version, so they were not checked", loose))
	}
}
