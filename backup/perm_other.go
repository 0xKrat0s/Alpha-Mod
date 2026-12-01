//go:build !unix

package backup

import "os"

// fileOwner has no meaning without POSIX ownership; archives keep -1/-1 and
// restores skip chown entirely.
func fileOwner(fi os.FileInfo) (int, int) { return -1, -1 }

func amRoot() bool { return false }

func chownPath(path string, uid, gid int) error { return nil }
