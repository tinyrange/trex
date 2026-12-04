package native

import (
	"fmt"
	"os"
)

// hostFileSize reports the stable byte length of an opened host path.
// Regular files use their inode size. Devices report zero through stat, so
// the native backend asks the device for its capacity instead. Block devices
// must report a positive capacity; character devices that are not disks keep
// their stat size.
func hostFileSize(file *os.File, info os.FileInfo) (int64, error) {
	mode := info.Mode()
	if mode&os.ModeDevice == 0 {
		return info.Size(), nil
	}
	size, err := deviceSize(file)
	if err == nil && size > 0 {
		return size, nil
	}
	if mode&os.ModeCharDevice != 0 {
		return info.Size(), nil
	}
	if err == nil {
		err = fmt.Errorf("device reports no capacity")
	}
	return 0, fmt.Errorf("open: block device %s size: %w", file.Name(), err)
}
