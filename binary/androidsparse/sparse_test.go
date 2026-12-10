package androidsparse

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"testing"
)

func TestSparseReadAndCRC(t *testing.T) {
	expected := []byte{1, 2, 3, 4, 0, 0, 0, 0, 9, 8, 7, 6, 9, 8, 7, 6}
	le := binary.LittleEndian
	data := make([]byte, headerSize+4)
	le.PutUint32(data, magic)
	le.PutUint16(data[4:], 1)
	le.PutUint16(data[8:], uint16(len(data)))
	le.PutUint16(data[10:], chunkSize+4)
	le.PutUint32(data[12:], 4)
	le.PutUint32(data[16:], 4)
	le.PutUint32(data[20:], 5)
	le.PutUint32(data[24:], crc32.ChecksumIEEE(expected))
	appendChunk := func(kind uint16, blocks uint32, payload []byte) {
		start := len(data)
		data = append(data, make([]byte, chunkSize+4)...)
		le.PutUint16(data[start:], kind)
		le.PutUint32(data[start+4:], blocks)
		le.PutUint32(data[start+8:], uint32(chunkSize+4+len(payload)))
		data = append(data, payload...)
	}
	appendChunk(rawChunk, 1, expected[:4])
	appendChunk(skipChunk, 1, nil)
	appendChunk(crcChunk, 0, le.AppendUint32(nil, crc32.ChecksumIEEE(expected[:8])))
	appendChunk(fillChunk, 2, expected[8:12])
	appendChunk(crcChunk, 0, le.AppendUint32(nil, crc32.ChecksumIEEE(expected)))

	image, err := Open(bytes.NewReader(data), true)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(expected))
	n, err := image.ReadAt(out, 2)
	if n != len(expected)-2 || err != io.EOF || !bytes.Equal(out[:n], expected[2:]) {
		t.Fatalf("read across chunks = %x, %d, %v", out, n, err)
	}
	out = out[:5]
	if _, err := image.ReadAt(out, 9); err != nil || !bytes.Equal(out, expected[9:14]) {
		t.Fatalf("unaligned fill = %x, %v", out, err)
	}
	if _, err := Open(bytes.NewReader(data[:len(data)-1]), false); err == nil {
		t.Fatal("truncated CRC chunk was accepted")
	}
	data[len(data)-1] ^= 1
	if _, err := Open(bytes.NewReader(data), true); err == nil {
		t.Fatal("invalid CRC was accepted")
	}
}
