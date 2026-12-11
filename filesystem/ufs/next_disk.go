package ufs

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// BuildNeXTPCDisk lays out a dedicated Intel disk with both stage-two loaders.
// The source NeXT CD label supplies the partition format and mount metadata.
func BuildNeXTPCDisk(root storage.Reader, template, boot1, boot2 []byte) (storage.Reader, error) {
	const front = 320
	const sector = 512
	if root.Size() <= 0 || root.Size()%sector != 0 || root.Size()/sector > math.MaxInt32 ||
		len(template) != 560 || string(template[:4]) != "dlV3" || template[188] != 'a' ||
		nextLabelChecksum(template) != binary.BigEndian.Uint16(template[558:]) ||
		len(boot1) != sector || len(boot2) == 0 || len(boot2) > 128*sector {
		return nil, fmt.Errorf("NeXT PC disk: invalid root, label or boot loader geometry")
	}
	header := make([]byte, front*sector)
	copy(header, boot1)
	copy(header[64*sector:], boot2)
	copy(header[192*sector:], boot2)
	label := header[nextPCLabel : nextPCLabel+560]
	copy(label, template)
	be := binary.BigEndian
	clear(label[4:8])
	clear(label[68:92])
	copy(label[68:], "fixed_rw_ide")
	be.PutUint32(label[92:], sector)
	be.PutUint32(label[96:], 16)
	be.PutUint32(label[100:], 63)
	sectors := uint32(root.Size() / sector)
	be.PutUint32(label[104:], (sectors+front+1007)/1008)
	be.PutUint16(label[112:], front)
	be.PutUint32(label[124:], 64)
	be.PutUint32(label[128:], 192)
	clear(label[132:156])
	copy(label[132:], "mach_kernel")
	be.PutUint32(label[190:], 0)
	be.PutUint32(label[194:], sectors)
	be.PutUint16(label[198:], 8192)
	be.PutUint16(label[200:], 1024)
	be.PutUint16(label[558:], nextLabelChecksum(label))
	be.PutUint32(label[4:], nextPCLabel/sector)
	return storage.Compose(storage.Range{Source: &starfile.Bytes{Data: header}, Length: int64(len(header))},
		storage.Range{Source: root, Length: root.Size()})
}

func NeXTPCDiskBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var root, label, boot1, boot2 starlark.Value
	if err := starlark.UnpackArgs("next_pc_disk", args, kwargs, "root", &root, "label", &label, "boot1", &boot1, "boot2", &boot2); err != nil {
		return nil, err
	}
	source, ok := root.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("next_pc_disk: expected a root filesystem file")
	}
	template, err := starfile.BytesForValue(label, 560)
	if err != nil {
		return nil, err
	}
	stage1, err := starfile.BytesForValue(boot1, 512)
	if err != nil {
		return nil, err
	}
	stage2, err := starfile.BytesForValue(boot2, 128*512)
	if err != nil {
		return nil, err
	}
	disk, err := BuildNeXTPCDisk(source, template, stage1, stage2)
	if err != nil {
		return nil, err
	}
	return starfile.NewReader("NeXT Intel hard disk", disk), nil
}
