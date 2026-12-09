package apm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/tinyrange/trex/filesystem/unixfs"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

const (
	classicBlockSize    = 512
	classicMapBlocks    = 63
	classicDriverBlocks = 32
)

// BuildClassicSCSI composes a Macintosh disk from an original SCSI disk
// driver and an HFS volume. The driver is a stage-1 Macintosh driver image
// beginning at its entry point, not an entire resource fork or partition.
func BuildClassicSCSI(volume, driver storage.Reader, name string) (storage.Reader, error) {
	if volume == nil || driver == nil || volume.Size() < 2048 || volume.Size()%classicBlockSize != 0 ||
		driver.Size() <= 0 || driver.Size() > classicDriverBlocks*classicBlockSize ||
		name == "" || len(name) > 32 || strings.ContainsRune(name, 0) {
		return nil, fmt.Errorf("apm: invalid classic SCSI volume, driver or partition name")
	}
	const driverStart = 1 + classicMapBlocks
	const volumeStart = driverStart + classicDriverBlocks
	const entries = 3
	volumeBlocks := volume.Size() / classicBlockSize
	if volumeBlocks > math.MaxUint32-volumeStart {
		return nil, fmt.Errorf("apm: classic SCSI volume exceeds block count")
	}
	be := binary.BigEndian
	header := mapHeader(classicBlockSize, entries, uint32(volumeStart+volumeBlocks))
	be.PutUint16(header[16:], 1)
	be.PutUint32(header[18:], driverStart)
	be.PutUint16(header[22:], uint16((driver.Size()+classicBlockSize-1)/classicBlockSize))
	be.PutUint16(header[24:], 1) // Macintosh SCSI driver
	const readWrite = 0x33       // valid, allocated, readable, writable
	writePartition(header[classicBlockSize:], entries, 1, classicMapBlocks, readWrite, "Apple", "Apple_partition_map")
	p := header[2*classicBlockSize:]
	writePartition(p, entries, driverStart, classicDriverBlocks, readWrite|0x48, "Mac Driver", "Apple_Driver")
	be.PutUint32(p[96:], uint32(driver.Size()))
	copy(p[120:], "68000")
	writePartition(header[3*classicBlockSize:], entries, volumeStart, uint32(volumeBlocks), readWrite, name, "Apple_HFS")

	mapGap := int64(driverStart*classicBlockSize - len(header))
	driverGap := classicDriverBlocks*classicBlockSize - driver.Size()
	return storage.Compose(
		storage.Range{Source: bytes.NewReader(header), Length: int64(len(header))},
		storage.Range{Source: unixfs.Zero(mapGap), Length: mapGap},
		storage.Range{Source: driver, Length: driver.Size()},
		storage.Range{Source: unixfs.Zero(driverGap), Length: driverGap},
		storage.Range{Source: volume, Length: volume.Size()},
	)
}

func BuildClassicSCSIBuiltin(_ *starlark.Thread, builtin *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var volume, driver starlark.Value
	var name string
	if err := starlark.UnpackArgs(builtin.Name(), args, kwargs, "volume", &volume, "driver", &driver, "name", &name); err != nil {
		return nil, err
	}
	v, vok := volume.(storage.Reader)
	d, dok := driver.(storage.Reader)
	if !vok || !dok {
		return nil, fmt.Errorf("%s: volume and driver must be files", builtin.Name())
	}
	r, err := BuildClassicSCSI(v, d, name)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("Apple SCSI disk", r), nil
}
