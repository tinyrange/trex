package macresource

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/tinyrange/trex/storage"
)

// Build writes a classic Macintosh resource fork from the original stored
// payloads. It preserves the order of types, and the order of entries within
// each type, including repeated IDs. Payloads are borrowed from their sources.
func Build(fork *Fork) (storage.Reader, error) {
	const (
		dataStart = 256
		typeStart = 28
	)
	if fork == nil || len(fork.Entries) > math.MaxUint16/12 {
		return nil, fmt.Errorf("mac resource: too many entries for the map")
	}
	var types [][4]byte
	var groups [][]Entry
	byType := make(map[[4]byte]int)
	for _, entry := range fork.Entries {
		index, exists := byType[entry.Type]
		if !exists {
			index = len(types)
			byType[entry.Type] = index
			types = append(types, entry.Type)
			groups = append(groups, nil)
		}
		groups[index] = append(groups[index], entry)
	}

	refStart := typeStart + 2 + len(types)*8
	nameStart := refStart + len(fork.Entries)*12
	if nameStart > math.MaxUint16 {
		return nil, fmt.Errorf("mac resource: reference table exceeds map offset limit")
	}
	resourceMap := make([]byte, nameStart)
	var names []byte
	nameOffsets := make(map[string]uint16)
	be := binary.BigEndian
	be.PutUint16(resourceMap[22:], fork.Attributes)
	be.PutUint16(resourceMap[24:], typeStart)
	be.PutUint16(resourceMap[26:], uint16(nameStart))
	be.PutUint16(resourceMap[typeStart:], uint16(len(types)-1))

	header := make([]byte, dataStart)
	ranges := []storage.Range{{Source: bytes.NewReader(header), Length: dataStart}}
	var dataSize int64
	nextRef := refStart
	for index, code := range types {
		group := groups[index]
		typeRecord := resourceMap[typeStart+2+index*8:]
		copy(typeRecord, code[:])
		be.PutUint16(typeRecord[4:], uint16(len(group)-1))
		be.PutUint16(typeRecord[6:], uint16(nextRef-typeStart))
		for _, entry := range group {
			if entry.StoredData == nil {
				return nil, fmt.Errorf("mac resource %q/%d: missing stored payload", code, entry.ID)
			}
			size := entry.StoredData.Size()
			if dataSize > 0xffffff || size < 0 || size > math.MaxUint32-dataStart-dataSize-4 {
				return nil, fmt.Errorf("mac resource %q/%d: payload exceeds data offset limit", code, entry.ID)
			}
			ref := resourceMap[nextRef : nextRef+12]
			be.PutUint16(ref, uint16(entry.ID))
			nameOffset := uint16(math.MaxUint16)
			if entry.Name != nil {
				name := string(entry.Name)
				offset, exists := nameOffsets[name]
				if !exists {
					if len(name) > math.MaxUint8 || len(names) >= math.MaxUint16 {
						return nil, fmt.Errorf("mac resource %q/%d: name exceeds map limit", code, entry.ID)
					}
					offset = uint16(len(names))
					nameOffsets[name] = offset
					names = append(names, byte(len(name)))
					names = append(names, entry.Name...)
				}
				nameOffset = offset
			}
			be.PutUint16(ref[2:], nameOffset)
			be.PutUint32(ref[4:], uint32(entry.Attributes)<<24|uint32(dataSize))
			nextRef += len(ref)

			var length [4]byte
			be.PutUint32(length[:], uint32(size))
			ranges = append(ranges, storage.Range{Source: bytes.NewReader(length[:]), Length: 4},
				storage.Range{Source: entry.StoredData, Length: size})
			dataSize += 4 + size
		}
	}
	resourceMap = append(resourceMap, names...)
	be.PutUint32(header, dataStart)
	be.PutUint32(header[4:], uint32(dataStart+dataSize))
	be.PutUint32(header[8:], uint32(dataSize))
	be.PutUint32(header[12:], uint32(len(resourceMap)))
	copy(resourceMap[:16], header[:16])
	ranges = append(ranges, storage.Range{Source: bytes.NewReader(resourceMap), Length: int64(len(resourceMap))})
	return storage.Compose(ranges...)
}
