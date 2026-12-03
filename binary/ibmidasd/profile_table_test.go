package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

func TestProfileTableLongRadixRecords(t *testing.T) {
	const address, space, owner, library = 1 << 24, 2 << 24, 3 << 24, 4 << 24
	rows := make([][]byte, 49)
	for i := range rows {
		row := bytes.Repeat([]byte{byte(i * 7)}, 528)
		copy(row, fmt.Sprintf("profile%010d", i))
		rows[i] = row
	}
	main, aux, err := ProfileTable(address, space, owner, library, 14, 23, rows)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, main.Size())
	if _, err := main.ReadAt(data, 0); err != nil {
		t.Fatal(err)
	}
	be := binary.BigEndian
	if be.Uint64(data[24:]) != space+PageBytes || be.Uint16(data[34:]) != 0xec5 || be.Uint64(data[0x410:]) != 49 || be.Uint32(data[0x108:]) != 49 || aux.Size() != PageBytes {
		t.Fatal("invalid profile table links or geometry")
	}
	decoded := decodedIndexRows(data)
	if len(decoded) != len(rows) {
		t.Fatalf("decoded %d of %d entries", len(decoded), len(rows))
	}
	for i, r := range rows {
		if !bytes.Equal(decoded[i], r) {
			t.Fatalf("corrupt long record %d", i)
		}
	}
	if _, _, err := ProfileTable(address, space, owner, library, 0, 0, [][]byte{rows[0], rows[0]}); err == nil {
		t.Fatal("accepted duplicate profile keys")
	}
}

func TestJobQueueAuthoritiesAndBindings(t *testing.T) {
	name := bytes.Repeat([]byte{0x40}, 30)
	copy(name, []byte{0xd8, 0xc3, 0xe3, 0xd3})
	const primary, space, profile, library = 1 << 24, 2 << 24, 3 << 24, 4 << 24
	for public, attr := range map[uint16]byte{0x0040: 0x20, 0x3810: 0x60} {
		index, associated, err := JobQueue(name, public, primary, space, profile, library, 1, 2)
		if err != nil {
			t.Fatal(err)
		}
		header := make([]byte, PageBytes)
		if _, err := index.ReadAt(header, 0); err != nil {
			t.Fatal(err)
		}
		be := binary.BigEndian
		if be.Uint16(header[0x4c:]) != public || header[0xc8] != attr || be.Uint64(header[0x58:]) != profile || be.Uint64(header[0x68:]) != library ||
			index.Size() != 2*PageBytes || associated.Size() != PageBytes || be.Uint32(header[0x108:]) != 1 {
			t.Fatalf("wrong empty queue geometry or authority %#04x", public)
		}
	}
	if _, _, err := JobQueue(name, 0x3810, primary, primary, profile, library, 0, 0); err == nil {
		t.Fatal("accepted overlapping index and space")
	}
	if _, _, err := JobQueue(name[:10], 0x3810, primary, space, profile, library, 0, 0); err == nil {
		t.Fatal("accepted unpadded catalog name")
	}
}

func decodedIndexRows(data []byte) [][]byte {
	return decodedRadixRows(data, PageBytes)
}

func decodedRadixRows(data []byte, root int) [][]byte {
	be := binary.BigEndian
	text := func(at int) []byte {
		off := (at &^ 65535) | int(be.Uint16(data[at+1:]))
		return data[off : off+int(data[at])+1]
	}
	var walk func(int, int, []byte)
	var decoded [][]byte
	walk = func(at, prev int, prefix []byte) {
		op := data[at]
		arg := int(be.Uint16(data[at+1:]))
		switch op & 0xc0 {
		case 0xc0:
			walk(arg<<8, arg<<8, prefix)
		case 0x80:
			pair := prev ^ arg
			if op&0x10 == 0 {
				prefix = append(bytes.Clone(prefix), text(pair+6)...)
			}
			walk(pair, at, prefix)
			walk(pair+3, at, prefix)
		default:
			if op != 0x60 {
				decoded = append(decoded, append(bytes.Clone(prefix), text(at)...))
			}
		}
	}
	walk(root, root, nil)
	return decoded
}
