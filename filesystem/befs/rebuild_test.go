package befs

import (
	"bytes"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestRebuildRelocatesNamespaceAndIndex(t *testing.T) {
	const blockSize = 2048
	image := make([]byte, 4<<20)
	super := image[superOffset:]
	copy(super, "Fixture")
	le.PutUint32(super[32:], magic1)
	le.PutUint32(super[36:], littleOrder)
	le.PutUint32(super[40:], blockSize)
	le.PutUint32(super[44:], 11)
	le.PutUint64(super[48:], uint64(len(image)/blockSize))
	le.PutUint32(super[64:], blockSize)
	le.PutUint32(super[68:], magic2)
	le.PutUint32(super[72:], 1)
	le.PutUint32(super[76:], 14)
	le.PutUint32(super[80:], 1)
	le.PutUint32(super[84:], clean)
	le.PutUint32(super[112:], magic3)
	putRun := func(dst []byte, block, count uint16) {
		le.PutUint16(dst[4:], block)
		le.PutUint16(dst[6:], count)
	}
	putRun(super[116:], 70, 1)
	putRun(super[124:], 80, 1)

	node := func(block, parent, attrs, data uint16, mode uint32, payload []byte) []byte {
		inode := image[int(block)*blockSize:]
		le.PutUint32(inode, inodeMagic)
		putRun(inode[4:], block, 1)
		le.PutUint32(inode[20:], mode)
		le.PutUint32(inode[24:], 1)
		if parent != 0 {
			putRun(inode[inodeParent:], parent, 1)
		}
		if attrs != 0 {
			putRun(inode[inodeAttrs:], attrs, 1)
		}
		le.PutUint32(inode[64:], blockSize)
		if len(payload) != 0 {
			count := (len(payload) + blockSize - 1) / blockSize
			putRun(inode[72:], data, uint16(count))
			le.PutUint64(inode[168:], uint64(count*blockSize))
			le.PutUint64(inode[208:], uint64(len(payload)))
			copy(image[int(data)*blockSize:], payload)
		}
		return inode
	}

	const duplicate = 3<<62 | 2048
	payload := []byte("Haiku file payload")
	node(70, 70, 0, 100, directory|0755, fixtureTree([]treeEntry{{".", 70}, {"..", 70}, {"file", 72}, {"link", 75}}, false))
	file := node(72, 70, 90, 110, 0o100644, payload)
	// A small-data string attribute shares the inode block.
	copy(file[232:247], []byte{0x52, 0x54, 0x53, 0x43, 1, 0, 2, 0, 'a', 0, 0, 0, 'x', 0, 0})
	link := node(75, 70, 0, 0, symlink|0777, nil)
	copy(link[72:], "file\x00")
	node(80, 0, 0, 120, directory|0700|0o4000000000, fixtureTree([]treeEntry{{"size", 82}}, false))
	index := fixtureTree([]treeEntry{{"size", duplicate}}, true)
	le.PutUint64(index[2048:], 2)
	le.PutUint64(index[2056:], 72)
	le.PutUint64(index[2064:], 75)
	node(82, 80, 0, 130, directory|0700|0o4000000000, index)
	node(90, 72, 0, 140, directory|0700|0o1000000000, fixtureTree([]treeEntry{{"external", 93}}, false))
	node(93, 90, 0, 150, 0o100644|0o2000000000, []byte("external attribute"))

	output, err := Rebuild(t.Context(), &starfile.Bytes{Data: image}, 6<<20)
	if err != nil {
		t.Fatal(err)
	}
	result, err := openVolume(output)
	if err != nil {
		t.Fatal(err)
	}
	inodes, err := result.readInodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.root == 70 || result.groupShift != 16 || len(inodes) != 7 || output.Size() != 6<<20 {
		t.Fatalf("geometry or graph not rebuilt: root=%d groupShift=%d inodes=%d size=%d", result.root, result.groupShift, len(inodes), output.Size())
	}
	root := inodes[result.root]
	renamedFile := int64(le.Uint64(root.tree.data[root.tree.values[2]:]))
	renamedLink := int64(le.Uint64(root.tree.data[root.tree.values[3]:]))
	got := inodes[renamedFile]
	data := make([]byte, len(payload))
	if err := readAt(got.data, data, 0); err != nil || !bytes.Equal(data, payload) ||
		!bytes.Equal(got.header[232:247], file[232:247]) || got.parent != result.root || inodes[got.attrs] == nil {
		t.Fatalf("file data, attributes or parent changed: %q, %v", data, err)
	}
	if string(inodes[renamedLink].header[72:77]) != "file\x00" {
		t.Fatal("inline symlink changed")
	}
	indexDir := inodes[result.index].tree
	index = inodes[int64(le.Uint64(indexDir.data[indexDir.values[0]:]))].tree.data
	if le.Uint64(index[2056:]) != uint64(renamedFile) || le.Uint64(index[2064:]) != uint64(renamedLink) {
		t.Fatal("duplicate index array did not follow renumbered inodes")
	}
	var bitmap [1]byte
	if err := readAt(output, bitmap[:], blockSize+renamedFile/8); err != nil || bitmap[0]&(1<<(renamedFile%8)) == 0 {
		t.Fatalf("relocated inode missing from bitmap: %v", err)
	}
}

type treeEntry struct {
	key string
	ref uint64
}

func fixtureTree(entries []treeEntry, duplicates bool) []byte {
	size := 2048
	if duplicates {
		size += 1024
	}
	data := make([]byte, size)
	le.PutUint32(data, treeMagic)
	le.PutUint32(data[4:], 1024)
	le.PutUint32(data[8:], 1)
	le.PutUint64(data[16:], 1024)
	le.PutUint64(data[24:], noLink)
	le.PutUint64(data[32:], uint64(size))
	n := data[1024:]
	for _, off := range []int{0, 8, 16} {
		le.PutUint64(n[off:], noLink)
	}
	keys := 0
	for _, e := range entries {
		keys += copy(n[28+keys:], e.key)
	}
	le.PutUint16(n[24:], uint16(len(entries)))
	le.PutUint16(n[26:], uint16(keys))
	ends := (28 + keys + 7) &^ 7
	p := 0
	for i, e := range entries {
		p += len(e.key)
		le.PutUint16(n[ends+2*i:], uint16(p))
		le.PutUint64(n[ends+2*len(entries)+8*i:], e.ref)
	}
	return data
}
