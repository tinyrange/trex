package apm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/tinyrange/trex/filesystem/unixfs"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

const opticalBlockSize, opticalMapBlockSize = 2048, 512

func mapHeader(blockSize, entries int, blocks uint32) []byte {
	header := make([]byte, (1+entries)*blockSize)
	copy(header, "ER")
	binary.BigEndian.PutUint16(header[2:], uint16(blockSize))
	binary.BigEndian.PutUint32(header[4:], blocks)
	return header
}

func writePartition(p []byte, entries, start, blocks, status uint32, name, kind string) {
	be := binary.BigEndian
	copy(p, "PM")
	be.PutUint32(p[4:], entries)
	be.PutUint32(p[8:], start)
	be.PutUint32(p[12:], blocks)
	copy(p[16:48], name)
	copy(p[48:80], kind)
	be.PutUint32(p[84:], blocks)
	be.PutUint32(p[88:], status)
}

// BuildHFSDisk wraps an HFS volume in a writable APM for firmware and kernels
// that have their own storage drivers. The volume bytes are borrowed.
func BuildHFSDisk(volume storage.Reader, name string) (storage.Reader, error) {
	if !validHFSVolume(volume, name) {
		return nil, fmt.Errorf("apm: invalid HFS disk volume or partition name")
	}
	const blockSize, entries, mapBlocks = 512, 2, 63
	const volumeStart = mapBlocks + 1
	blocks := volume.Size() / blockSize
	if blocks > math.MaxUint32-volumeStart {
		return nil, fmt.Errorf("apm: HFS disk volume exceeds block count")
	}
	header := mapHeader(blockSize, entries, uint32(volumeStart+blocks))
	const readWrite = 0x33
	writePartition(header[blockSize:], entries, 1, mapBlocks, readWrite, "Apple", "Apple_partition_map")
	writePartition(header[2*blockSize:], entries, volumeStart, uint32(blocks), readWrite, name, "Apple_HFS")
	gap := int64(volumeStart*blockSize - len(header))
	return storage.Compose(
		storage.Range{Source: bytes.NewReader(header), Length: int64(len(header))},
		storage.Range{Source: unixfs.Zero(gap), Length: gap},
		storage.Range{Source: volume, Length: volume.Size()},
	)
}

// BuildHFSOptical places an existing HFS volume behind a read-only Apple
// Partition Map on 2048-byte optical media. The volume bytes are borrowed.
func BuildHFSOptical(volume storage.Reader, name string) (storage.Reader, error) {
	// The driver descriptor reports optical sectors, while Apple CD
	// partition records and their extents use 512-byte logical blocks.
	const deviceBlockSize, mapBlockSize, entries = opticalBlockSize, opticalMapBlockSize, 2
	const volumeStart = deviceBlockSize / mapBlockSize
	if !validHFSVolume(volume, name) {
		return nil, fmt.Errorf("apm: invalid optical HFS volume or partition name")
	}
	size := volume.Size()
	if size > int64(math.MaxUint32-volumeStart)*mapBlockSize {
		return nil, fmt.Errorf("apm: optical HFS volume exceeds block count")
	}
	deviceBlocks := (size+deviceBlockSize-1)/deviceBlockSize + 1
	header := make([]byte, deviceBlockSize)
	copy(header, "ER")
	binary.BigEndian.PutUint16(header[2:], deviceBlockSize)
	binary.BigEndian.PutUint32(header[4:], uint32(deviceBlocks))
	const readOnly = 0x13 // valid, allocated, readable
	writePartition(header[mapBlockSize:], entries, 1, entries, readOnly, "Apple", "Apple_partition_map")
	writePartition(header[2*mapBlockSize:], entries, volumeStart, uint32(size/mapBlockSize), readOnly, name, "Apple_HFS")
	pad := (deviceBlocks-1)*deviceBlockSize - size
	return storage.Compose(
		storage.Range{Source: bytes.NewReader(header), Length: int64(len(header))},
		storage.Range{Source: volume, Length: size},
		storage.Range{Source: unixfs.Zero(pad), Length: pad},
	)
}

func validHFSVolume(volume storage.Reader, name string) bool {
	return volume != nil && volume.Size() >= opticalBlockSize && volume.Size()%opticalMapBlockSize == 0 &&
		name != "" && len(name) <= 32 && !strings.ContainsRune(name, 0)
}

// BuildHFSOpticalWithDrivers replaces the single HFS volume on an Apple
// boot CD. It retains original boot drivers at their recorded addresses and
// discards the donor's Apple_Patches payloads, which target the donor OS.
// Driver payloads and the replacement HFS bytes are borrowed from their inputs.
func BuildHFSOpticalWithDrivers(volume storage.Reader, name string, driverDisc storage.Reader) (storage.Reader, error) {
	if !validHFSVolume(volume, name) || driverDisc == nil {
		return nil, fmt.Errorf("apm: invalid optical HFS volume, partition name or driver disc")
	}
	donor := starfile.NewReader("Apple optical driver disc", driverDisc)
	m, err := Open(donor, opticalMapBlockSize, 4096)
	if err != nil {
		return nil, err
	}
	if m.DeviceBlockSize != opticalBlockSize {
		return nil, fmt.Errorf("apm: driver disc must use 2048-byte device blocks")
	}
	var hfs *Partition
	var patches []Partition
	for i := range m.Partitions {
		p := &m.Partitions[i]
		switch string(p.Type) {
		case "Apple_HFS":
			if hfs != nil || p.DataStart != 0 {
				return nil, fmt.Errorf("apm: expected a single optical HFS volume with no data offset")
			}
			hfs = p
		case "Apple_Patches":
			patches = append(patches, *p)
		}
	}
	if hfs == nil {
		return nil, fmt.Errorf("apm: driver disc has no Apple_HFS partition")
	}
	start := int64(hfs.Start) * opticalMapBlockSize
	headerSize := int64(len(m.Partitions)+1) * opticalMapBlockSize
	if start < headerSize || volume.Size()/opticalMapBlockSize > int64(math.MaxUint32)-int64(hfs.Start) {
		return nil, fmt.Errorf("apm: optical HFS partition exceeds map bounds")
	}
	for i := range m.Partitions {
		p := &m.Partitions[i]
		if p == hfs || string(p.Type) == "Apple_Free" {
			continue
		}
		if (int64(p.Start)+int64(p.Blocks))*int64(p.BlockSize) > start {
			return nil, fmt.Errorf("apm: partition %d extends beyond the driver area", p.Index)
		}
	}
	header := make([]byte, headerSize)
	if _, err := starfile.ReadFullAt(donor, header, 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	driverCount := int(be.Uint16(header[16:]))
	if driverCount == 0 {
		return nil, fmt.Errorf("apm: driver disc has no driver descriptors")
	}
	for i := range driverCount {
		if offset := int64(be.Uint32(header[18+i*8:])) * opticalBlockSize; offset < headerSize || offset >= start {
			return nil, fmt.Errorf("apm: optical driver %d starts outside the driver area", i)
		}
	}
	size := start + volume.Size()
	pad := (opticalBlockSize - size%opticalBlockSize) % opticalBlockSize
	be.PutUint32(header[4:], uint32((size+pad)/opticalBlockSize))
	record := header[hfs.Index*opticalMapBlockSize:]
	blocks := uint32(volume.Size() / opticalMapBlockSize)
	be.PutUint32(record[12:], blocks)
	clear(record[16:48])
	copy(record[16:48], name)
	be.PutUint32(record[84:], blocks)
	sort.Slice(patches, func(i, j int) bool { return patches[i].Start < patches[j].Start })
	ranges := []storage.Range{{Source: bytes.NewReader(header), Length: headerSize}}
	cursor := headerSize
	for _, p := range patches {
		offset, length := int64(p.Start)*opticalMapBlockSize, int64(p.Blocks)*opticalMapBlockSize
		if offset < cursor {
			return nil, fmt.Errorf("apm: Apple_Patches partition %d overlaps the map or another patch partition", p.Index)
		}
		record := header[p.Index*opticalMapBlockSize:]
		clear(record[16:80])
		copy(record[48:80], "Apple_Free")
		ranges = append(ranges,
			storage.Range{Source: driverDisc, Offset: cursor, Length: offset - cursor},
			storage.Range{Source: unixfs.Zero(length), Length: length},
		)
		cursor = offset + length
	}
	return storage.Compose(append(ranges,
		storage.Range{Source: driverDisc, Offset: cursor, Length: start - cursor},
		storage.Range{Source: volume, Length: volume.Size()},
		storage.Range{Source: unixfs.Zero(pad), Length: pad},
	)...)
}

func BuildHFSOpticalBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var volume, drivers starlark.Value
	var name string
	if err := starlark.UnpackArgs("apm_hfs_optical", args, kwargs, "volume", &volume, "name", &name, "driver_disc??", &drivers); err != nil {
		return nil, err
	}
	v, ok := volume.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("apm_hfs_optical: volume must be a file")
	}
	var image storage.Reader
	var err error
	if drivers == nil {
		image, err = BuildHFSOptical(v, name)
	} else {
		disc, ok := drivers.(storage.Reader)
		if !ok {
			return nil, fmt.Errorf("apm_hfs_optical: driver_disc must be a file")
		}
		image, err = BuildHFSOpticalWithDrivers(v, name, disc)
	}
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("Apple HFS optical disc", image), nil
}

func BuildHFSDiskBuiltin(_ *starlark.Thread, builtin *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var volume starlark.Value
	var name string
	if err := starlark.UnpackArgs(builtin.Name(), args, kwargs, "volume", &volume, "name", &name); err != nil {
		return nil, err
	}
	v, ok := volume.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("apm_hfs_disk: volume must be a file")
	}
	image, err := BuildHFSDisk(v, name)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("Apple HFS disk", image), nil
}
