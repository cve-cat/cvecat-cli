package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Version is the release this source builds. Bump it with each release.
const Version = "0.0.1"

func versionLine() string {
	return fmt.Sprintf("cvecat-cli %s (commit %s, %s, %s/%s)",
		Version, commit(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// commit is the git commit Go recorded at build time, or "unknown" when it
// recorded none (built outside a repository, or with "go run").
func commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return commitFrom(info.Settings)
}

func commitFrom(settings []debug.BuildSetting) string {
	revision, modified := "", false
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
	if len(revision) > 12 {
		revision = revision[:12]
	}
	if modified {
		revision += "-modified"
	}
	return revision
}
