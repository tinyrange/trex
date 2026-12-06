//go:build darwin || freebsd

package native

import (
	"os"

	"golang.org/x/sys/unix"
)

// isNetworkFilesystem reports whether file lives on a filesystem whose reads
// cross a network.
func isNetworkFilesystem(file *os.File) bool {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &stat); err != nil {
		return false
	}
	name := make([]byte, 0, len(stat.Fstypename))
	for _, c := range stat.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	switch string(name) {
	case "nfs", "smbfs", "afpfs", "webdav", "cifs":
		return true
	}
	return false
}
