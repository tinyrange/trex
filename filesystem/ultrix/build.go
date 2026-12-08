package ultrix

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/tinyrange/trex/filesystem"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

const (
	labelOffset = 31*512 + 440
	bootSize    = 16 * 512
)

// BuildDisk installs the release's bootstrap before the root superblock and
// puts the DEC partition table at the end of that superblock. Partition a
// contains the root, b contains the remaining swap space and c spans the disk.
func BuildDisk(root, bootstrap starfile.File, sectors uint32) (starfile.File, error) {
	if bootstrap.Size() != bootSize || root.Size() <= labelOffset+72 || root.Size()%512 != 0 ||
		root.Size()/512 >= int64(sectors) || sectors > math.MaxInt32 {
		return nil, fmt.Errorf("ultrix disk: invalid bootstrap, root, or swap geometry")
	}
	rootSectors := uint32(root.Size() / 512)
	label := make([]byte, 72)
	le := binary.LittleEndian
	le.PutUint32(label, 0x32957)
	le.PutUint32(label[4:], 1)
	le.PutUint32(label[8:], rootSectors)
	le.PutUint32(label[16:], sectors-rootSectors)
	le.PutUint32(label[20:], rootSectors)
	le.PutUint32(label[24:], sectors)
	return filesystem.NewGeneratedImage("Ultrix system disk", int64(sectors)*512, []filesystem.ExtentSpec{
		{Start: 0, Size: bootSize, File: bootstrap},
		{Start: bootSize, Size: labelOffset - bootSize, File: root, Offset: bootSize},
		{Start: labelOffset, Size: int64(len(label)), Data: label},
		{Start: labelOffset + int64(len(label)), Size: root.Size() - labelOffset - int64(len(label)), File: root, Offset: labelOffset + int64(len(label))},
	}), nil
}

func BuildBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var root, boot starlark.Value
	var sectors uint32
	if err := starlark.UnpackArgs("ultrix_disk", args, kwargs, "root", &root, "bootstrap", &boot, "sectors", &sectors); err != nil {
		return nil, err
	}
	rootFile, rootOK := root.(starfile.File)
	bootFile, bootOK := boot.(starfile.File)
	if !rootOK || !bootOK {
		return nil, fmt.Errorf("ultrix_disk: root and bootstrap must be files")
	}
	return BuildDisk(rootFile, bootFile, sectors)
}
