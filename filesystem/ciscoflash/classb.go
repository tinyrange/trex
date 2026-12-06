// Package ciscoflash reads the linear Class B flash layout used by classic IOS.
package ciscoflash

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/tinyrange/trex/storage"
)

const (
	HeaderSize = 64
	magic      = 0xbad00b1e
)

// Entry describes a file in a Class B flash partition.
type Entry struct {
	Name     string
	Offset   int64
	Data     *io.SectionReader
	Checksum uint16
	Deleted  bool
}

// Open reads the headers of a flash partition, leaving file contents in place.
func Open(source storage.Reader) ([]Entry, error) {
	var entries []Entry
	var header [HeaderSize]byte
	size := source.Size()
	for offset := int64(0); offset <= size-4; {
		if _, err := source.ReadAt(header[:4], offset); err != nil {
			return nil, err
		}
		switch binary.BigEndian.Uint32(header[:]) {
		case 0xffffffff:
			return entries, nil
		case magic:
		default:
			return nil, fmt.Errorf("ciscoflash: invalid file header at %#x", offset)
		}
		if offset > size-HeaderSize {
			return nil, fmt.Errorf("ciscoflash: truncated file header at %#x", offset)
		}
		if _, err := source.ReadAt(header[4:], offset+4); err != nil {
			return nil, err
		}
		length := int64(binary.BigEndian.Uint32(header[4:]))
		name, _, terminated := bytes.Cut(header[16:], []byte{0})
		if length > size-offset-HeaderSize || !terminated || len(name) == 0 {
			return nil, fmt.Errorf("ciscoflash: invalid file extent or name at %#x", offset)
		}
		entry := Entry{
			Name: string(name), Offset: offset, Data: io.NewSectionReader(source, offset+HeaderSize, length),
			Checksum: binary.BigEndian.Uint16(header[8:]), Deleted: header[11]&1 == 0,
		}
		entries = append(entries, entry)
		offset += HeaderSize + storage.Align(length, 4)
	}
	return entries, nil
}

// Header encodes an active file's header. The caller places its data directly
// after the header and rounds the next record's position to a four-byte boundary.
func Header(name string, length uint32, checksum uint16) ([HeaderSize]byte, error) {
	var header [HeaderSize]byte
	if name == "" || len(name) >= len(header)-16 || strings.ContainsAny(name, "\x00\r\n/:\\") {
		return header, fmt.Errorf("ciscoflash: invalid flash filename %q", name)
	}
	binary.BigEndian.PutUint32(header[:], magic)
	binary.BigEndian.PutUint32(header[4:], length)
	binary.BigEndian.PutUint16(header[8:], checksum)
	binary.BigEndian.PutUint16(header[10:], 0xffff)
	copy(header[16:], name)
	return header, nil
}

// Checksum computes the complemented one's-complement sum of big-endian
// 16-bit words. An odd final byte occupies the high half of the last word.
func Checksum(source storage.Reader) (uint16, error) {
	var sum uint32
	var data [8192]byte
	for offset := int64(0); offset < source.Size(); {
		n := int(min(int64(len(data)), source.Size()-offset))
		if _, err := source.ReadAt(data[:n], offset); err != nil {
			return 0, err
		}
		for i := 0; i+1 < n; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(data[i:]))
		}
		if n&1 != 0 {
			sum += uint32(data[n-1]) << 8
		}
		sum = sum&0xffff + sum>>16
		offset += int64(n)
	}
	return ^uint16(sum&0xffff + sum>>16), nil
}
