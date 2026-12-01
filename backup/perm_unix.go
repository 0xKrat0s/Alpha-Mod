//go:build unix

package backup

import (
	"os"
	"syscall"
)

// fileOwner reports the numeric uid/gid of a file. Unknown ownership (-1/-1)
// happens on filesystems without owners; those entries restore unchowned.
func fileOwner(fi os.FileInfo) (int, int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}

// amRoot reports whether this process may chown (only root can).
func amRoot() bool { return os.Geteuid() == 0 }

// chownPath applies the archived numeric ownership. Used on restore when
// running as root so the server's unprivileged runtime user (uid 10001 in the
// container image) keeps owning its keys and data.
func chownPath(path string, uid, gid int) error {
	if uid < 0 || gid < 0 {
		return nil
	}
	return os.Chown(path, uid, gid)
}
