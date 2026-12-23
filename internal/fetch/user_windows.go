// The Windows counterpart of user_unix.go. %TEMP% is already the user's own
// there, so nothing is needed to keep users apart.

package fetch

import "io/fs"

// isWindows is for the few differences too small for a file per system.
const isWindows = true

// userSuffix returns the part of the folder's name that tells users apart:
// none.
func userSuffix() string { return "" }

// privateToUser reports whether only the user can write to the folder. Windows
// sees to that for %TEMP%.
func privateToUser(fs.FileInfo) bool { return true }
