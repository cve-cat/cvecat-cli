//go:build unix

// What makes the cache folder the user's own, on Linux and macOS. The
// temporary folder can be shared there. user_windows.go is the counterpart.

package fetch

import (
	"io/fs"
	"os"
	"strconv"
	"syscall"
)

// isWindows is for the few differences too small for a file per system.
const isWindows = false

// userSuffix returns the part of the folder's name that tells users apart. It
// is the number and not the name, which containers often lack.
func userSuffix() string { return "-" + strconv.Itoa(os.Getuid()) }

// privateToUser reports whether the current user owns the folder and nobody
// else can write to it.
func privateToUser(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && info.Mode().Perm()&0o022 == 0 // 0o022: write permission for group and others
}
