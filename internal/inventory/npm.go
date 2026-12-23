// Reading npm packages: those of a project, from its lock file, or those
// installed globally, from the folders they are in.

package inventory

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// npmLocks are the files that list a project's packages, the surest first. The
// last is npm's own note of what is installed, for projects without a lock file.
var npmLocks = []string{"npm-shrinkwrap.json", "package-lock.json", "node_modules/.package-lock.json"}

// npm returns the packages of the project in h.Dir, or the global ones if there
// is no project or h.Global asks for them.
func (h *Host) npm() (*List, error) {
	if h.Global {
		return h.npmGlobal()
	}
	for _, name := range npmLocks {
		path := filepath.Join(h.Dir, filepath.FromSlash(name))
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		list := &List{Place: path}
		if list.Packages, err = parseNPM(data); err != nil {
			return nil, errors.New(path + ": " + err.Error())
		}
		return list, nil
	}
	list, err := h.npmGlobal()
	// A project of another tool must not look as if it had been checked.
	for _, name := range []string{"yarn.lock", "pnpm-lock.yaml", "bun.lock"} {
		if _, statErr := os.Stat(filepath.Join(h.Dir, name)); statErr == nil {
			if err != nil {
				list, err = &List{}, nil
			}
			list.Notes = append(list.Notes, name+" cannot be read yet, so this project's packages were not checked")
		}
	}
	return list, err
}

// npmGlobal returns the packages installed for all projects, npm's own included.
func (h *Host) npmGlobal() (*List, error) {
	out, err := h.Run("npm", "root", "-g")
	if err != nil {
		return nil, ErrNone // no npm, so no global packages of its either
	}
	list := &List{Place: strings.TrimSpace(string(out))}
	if !filepath.IsAbs(list.Place) {
		return nil, errors.New("npm did not say where its global packages are")
	}
	err = filepath.WalkDir(list.Place, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // npm creates the folder with the first package
		} else if err != nil {
			return err
		}
		// Packages are the folders in a node_modules, or in a scope there. Other
		// package.json files are test data and the like.
		parent := filepath.Dir(filepath.Dir(path))
		if strings.HasPrefix(filepath.Base(parent), "@") {
			parent = filepath.Dir(parent)
		}
		if d.Name() != "package.json" || d.IsDir() || filepath.Base(parent) != "node_modules" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var p struct{ Name, Version string }
		// One broken file must not hide all other packages.
		if json.Unmarshal(data, &p) != nil {
			list.Notes = append(list.Notes, path+" is not valid JSON")
		} else if p.Name != "" && p.Version != "" {
			list.Packages = append(list.Packages, Package{Name: p.Name, Version: p.Version, Place: filepath.Dir(path)})
		}
		return nil
	})
	return list, err
}

// npmTree is the older form of a lock file, and that of "npm ls --json":
// packages inside the packages that need them.
type npmTree struct {
	Version      json.RawMessage    `json:"version"` // not always a text in "npm ls" output
	Dependencies map[string]npmTree `json:"dependencies"`
}

// parseNPM reads a lock file of any version, or the output of "npm ls --all
// --json". A package that is there several times in one version is returned
// once.
func parseNPM(data []byte) ([]Package, error) {
	var file struct {
		// Since npm 7: by folder, such as "node_modules/a/node_modules/b".
		Packages map[string]struct {
			Name    string // only if the folder has another name
			Version string
			Link    bool // a folder of the project itself
		}
		Dependencies map[string]npmTree
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	var all []Package
	add := func(name, version string) {
		p := Package{Name: name, Version: version}
		if name != "" && version != "" && !slices.Contains(all, p) {
			all = append(all, p)
		}
	}
	const folder = "node_modules/"
	for path, p := range file.Packages {
		i := strings.LastIndex(path, folder)
		if i < 0 || p.Link { // the project itself, or a part of it
			continue
		}
		name := p.Name
		if name == "" {
			name = path[i+len(folder):]
		}
		add(name, p.Version)
	}
	// Version 2 files have both forms, with the same packages in them.
	if len(file.Packages) == 0 {
		var walk func(map[string]npmTree)
		walk = func(tree map[string]npmTree) {
			for name, p := range tree {
				var version string
				json.Unmarshal(p.Version, &version) // "" if it is not a text
				add(name, version)
				walk(p.Dependencies)
			}
		}
		walk(file.Dependencies)
	}
	return all, nil
}
