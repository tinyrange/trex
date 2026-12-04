package native

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Disk ioctls from <sys/disk.h>: _IOR('d', 24, uint32_t) and
// _IOR('d', 25, uint64_t).
const (
	darwinGetBlockSize  = 0x40046418
	darwinGetBlockCount = 0x40086419
)

// deviceSize asks the kernel for a disk device's byte capacity.
func deviceSize(file *os.File) (int64, error) {
	conn, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var blockSize uint32
	var blockCount uint64
	var errno unix.Errno
	if err := conn.Control(func(fd uintptr) {
		if _, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, darwinGetBlockSize, uintptr(unsafe.Pointer(&blockSize))); errno == 0 {
			_, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, darwinGetBlockCount, uintptr(unsafe.Pointer(&blockCount)))
		}
	}); err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	return int64(blockSize) * int64(blockCount), nil
}
