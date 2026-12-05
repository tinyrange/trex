package xcoff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/storage"
)

// Import64 identifies an AIX symbol imported from a shared archive member.
// The loader puts its address in the executable's TOC. A zero storage class
// selects XMC_DS for a function descriptor.
type Import64 struct {
	Path, Archive, Member, Symbol string
	StorageClass                  byte
}

// Executable64 wraps big-endian PowerPC code in an AIX executable. Entry is
// relative to text. At entry r2 points to the first import slot, and the
// slots follow imports in order with a stride of eight bytes.
func Executable64(text storage.Reader, entry int64, imports []Import64) (storage.Reader, error) {
	const (
		headerBytes = 24 + 120 + 4*72
		descriptor  = 16
		toc         = descriptor + 24
	)
	if text == nil || text.Size() == 0 || text.Size() > 1<<31 || text.Size()%4 != 0 ||
		entry < 0 || entry%4 != 0 || entry >= text.Size() {
		return nil, fmt.Errorf("xcoff64 executable: invalid text or entry")
	}
	if len(imports) > 4096 {
		return nil, fmt.Errorf("xcoff64 executable: TOC import limit")
	}

	type library struct{ path, archive, member string }
	indices := make(map[library]uint32)
	importIDs := []byte("/usr/lib:/lib\x00\x00\x00")
	names := make([]byte, 0)
	symbols := make([]byte, 24*(1+len(imports)))
	relocations := make([]byte, 16*(2+len(imports)))
	be := binary.BigEndian
	addSymbol := func(index int, name string, value uint64, section uint16, kind, class byte, library uint32) {
		row := symbols[index*24:][:24]
		be.PutUint64(row, value)
		be.PutUint32(row[8:], uint32(len(names)+2))
		be.PutUint16(row[12:], section)
		row[14], row[15] = kind, class
		be.PutUint32(row[16:], library)
		names = be.AppendUint16(names, uint16(len(name)+1))
		names = append(names, name...)
		names = append(names, 0)
	}
	addRelocation := func(index int, address uint64, symbol uint32) {
		row := relocations[index*16:][:16]
		be.PutUint64(row, address)
		be.PutUint16(row[8:], 0x3f00) // 64-bit R_POS
		be.PutUint16(row[10:], 2)     // .data
		be.PutUint32(row[12:], symbol)
	}
	addSymbol(0, "__start", descriptor, 2, 0x21, 10, 0)
	addRelocation(0, descriptor, 0)   // .text
	addRelocation(1, descriptor+8, 1) // .data
	for i, imp := range imports {
		if imp.Archive == "" || imp.Member == "" || imp.Symbol == "" {
			return nil, fmt.Errorf("xcoff64 executable: incomplete import %d", i)
		}
		for _, value := range []string{imp.Path, imp.Archive, imp.Member, imp.Symbol} {
			if len(value) > 4095 || strings.ContainsRune(value, 0) {
				return nil, fmt.Errorf("xcoff64 executable: invalid import %d", i)
			}
		}
		key := library{imp.Path, imp.Archive, imp.Member}
		index := indices[key]
		if index == 0 {
			index = uint32(len(indices) + 1)
			indices[key] = index
			importIDs = append(importIDs, imp.Path...)
			importIDs = append(importIDs, 0)
			importIDs = append(importIDs, imp.Archive...)
			importIDs = append(importIDs, 0)
			importIDs = append(importIDs, imp.Member...)
			importIDs = append(importIDs, 0)
		}
		class := imp.StorageClass
		if class == 0 {
			class = 10
		}
		addSymbol(i+1, imp.Symbol, 0, 0, 0x40, class, index)
		addRelocation(i+2, uint64(toc+i*8), uint32(i+4))
	}

	const loaderHeaderBytes = 56
	loader := make([]byte, loaderHeaderBytes)
	relocationOffset := loaderHeaderBytes + len(symbols)
	importOffset := relocationOffset + len(relocations)
	nameOffset := importOffset + len(importIDs)
	for i, value := range []uint32{1, uint32(len(symbols) / 24), uint32(len(relocations) / 16),
		uint32(len(importIDs)), uint32(len(indices) + 1), uint32(len(names))} {
		be.PutUint32(loader[i*4:], value)
	}
	for i, offset := range []int{importOffset, nameOffset, loaderHeaderBytes, relocationOffset} {
		be.PutUint64(loader[24+i*8:], uint64(offset))
	}
	loader = append(loader, symbols...)
	loader = append(loader, relocations...)
	loader = append(loader, importIDs...)
	loader = append(loader, names...)

	data := make([]byte, toc+8*max(1, len(imports)))
	be.PutUint64(data[descriptor:], uint64(headerBytes+entry))
	be.PutUint64(data[descriptor+8:], toc)
	dataOffset := (headerBytes + text.Size() + 7) &^ 7
	loaderOffset := dataOffset + int64(len(data))
	header := make([]byte, headerBytes)
	be.PutUint16(header, 0x01f7)
	be.PutUint16(header[2:], 4)
	be.PutUint16(header[16:], 120)
	be.PutUint16(header[18:], 0x9007) // executable, dynamic loader, no link-time tables
	aux := header[24:144]
	be.PutUint16(aux, 0x10b)
	be.PutUint16(aux[2:], 1)
	be.PutUint64(aux[8:], headerBytes)
	be.PutUint64(aux[24:], toc)
	for i, v := range []uint16{2, 1, 2, 2, 4, 3, 2, 3} {
		be.PutUint16(aux[32+i*2:], v)
	}
	copy(aux[48:], []byte{'1', 'L', 0, 0x4c})
	be.PutUint64(aux[56:], uint64(text.Size()))
	be.PutUint64(aux[64:], uint64(len(data)))
	be.PutUint64(aux[72:], 8)
	be.PutUint64(aux[80:], descriptor)
	section := func(index int, name string, address, size, offset int64, flags uint32) {
		row := header[144+index*72:][:72]
		copy(row, name)
		be.PutUint64(row[8:], uint64(address))
		be.PutUint64(row[16:], uint64(address))
		be.PutUint64(row[24:], uint64(size))
		be.PutUint64(row[32:], uint64(offset))
		be.PutUint32(row[64:], flags)
	}
	section(0, ".text", headerBytes, text.Size(), headerBytes, 0x20)
	section(1, ".data", 0, int64(len(data)), dataOffset, 0x40)
	section(2, ".bss", int64(len(data)), 8, 0, 0x80)
	section(3, ".loader", 0, int64(len(loader)), loaderOffset, 0x1000)
	pad := make([]byte, dataOffset-headerBytes-text.Size())
	return storage.Compose(
		storage.Range{Source: bytes.NewReader(header), Length: headerBytes},
		storage.Range{Source: text, Length: text.Size()},
		storage.Range{Source: bytes.NewReader(pad), Length: int64(len(pad))},
		storage.Range{Source: bytes.NewReader(data), Length: int64(len(data))},
		storage.Range{Source: bytes.NewReader(loader), Length: int64(len(loader))},
	)
}
