// The version command: which release this is, and exactly what it was built
// from, for bug reports and for checking a deployed binary.

package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Version is the release this source builds. Bump it before each release, here and
// in the README: the tag has to be the same with a "v" in front. It is also sent
// to cve.cat in the user agent.
const Version = "1.0.0-rc2"

// versionLine returns the line "cvecat version" prints: the release, the git
// commit, the Go version and the platform.
func versionLine() string {
	return fmt.Sprintf("cvecat %s (commit %s, %s, %s/%s)",
		Version, commit(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// commit returns the git commit Go recorded at build time, or "unknown" when
// it recorded none (built outside a repository, or with "go run").
func commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return commitFrom(info.Settings)
}

// commitFrom does the work of commit, given the build settings Go recorded. It
// is apart so that tests can pass settings of their own.
func commitFrom(settings []debug.BuildSetting) string {
	revision, modified := "", false
	// Pick the two git facts out of the list, which also holds compiler flags
	// and the like.
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return "unknown"
	}
	if len(revision) > 12 { // enough to be unique, and short enough to read out
		revision = revision[:12]
	}
	// The commit alone would be misleading: the source had changes that no
	// commit holds.
	if modified {
		revision += "-modified"
	}
	return revision
}
