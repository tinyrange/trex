//go:build linux || freebsd

package native

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// deviceSize asks the kernel for a disk device's byte capacity.
func deviceSize(file *os.File) (int64, error) {
	conn, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var size uint64
	var errno unix.Errno
	if err := conn.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall(unix.SYS_IOCTL, fd, deviceSizeRequest, uintptr(unsafe.Pointer(&size)))
	}); err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	return int64(size), nil
}
