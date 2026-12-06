package native

import (
	"os"

	"golang.org/x/sys/unix"
)

// isNetworkFilesystem reports whether file lives on a filesystem whose reads
// cross a network. FUSE is excluded because it is often local (for example
// ntfs-3g); request caching explicitly for sshfs and similar mounts.
func isNetworkFilesystem(file *os.File) bool {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &stat); err != nil {
		return false
	}
	switch uint32(stat.Type) {
	case unix.NFS_SUPER_MAGIC, unix.SMB_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.SMB2_SUPER_MAGIC,
		unix.CEPH_SUPER_MAGIC, unix.AFS_SUPER_MAGIC, unix.AFS_FS_MAGIC, unix.CODA_SUPER_MAGIC, unix.V9FS_MAGIC:
		return true
	}
	return false
}
