package fossil

import "path"

const (
	metaHeaderSize = 12
	metaIndexSize  = 4
	metaIndexCount = blockSize / 100
)

func directoryEntry(n *inode, name string, entry, meta uint32) []byte {
	out := be.AppendUint32(nil, 0x1c4d9072)
	out = be.AppendUint16(out, 9)
	out = appendString(out, name)
	out = be.AppendUint32(out, entry)
	out = be.AppendUint32(out, 0) // entry generation
	out = be.AppendUint32(out, meta)
	out = be.AppendUint32(out, 0) // metadata generation
	out = be.AppendUint64(out, n.qid)
	out = appendString(out, n.Owner)
	out = appendString(out, n.Group)
	out = appendString(out, n.Owner) // last modifier
	out = be.AppendUint32(out, n.Modified)
	out = be.AppendUint32(out, 0) // modification count
	out = be.AppendUint32(out, n.Modified)
	out = be.AppendUint32(out, n.Modified)
	mode := n.Mode & 0777
	mode |= (n.Mode & Directory) >> 16
	mode |= (n.Mode & Append) >> 18
	mode |= (n.Mode & Exclusive) >> 16
	return be.AppendUint32(out, mode)
}

func appendString(out []byte, s string) []byte {
	out = be.AppendUint16(out, uint16(len(s)))
	return append(out, s...)
}

func metadataBlock(records [][]byte) []byte {
	offset := metaHeaderSize + metaIndexCount*metaIndexSize
	block := make([]byte, offset)
	be.PutUint32(block, 0x5656fc7a)
	be.PutUint16(block[8:], metaIndexCount)
	be.PutUint16(block[10:], uint16(len(records)))
	for i, record := range records {
		at := metaHeaderSize + i*metaIndexSize
		be.PutUint16(block[at:], uint16(offset))
		be.PutUint16(block[at+2:], uint16(len(record)))
		block = append(block, record...)
		offset += len(record)
	}
	be.PutUint16(block[4:], uint16(offset))
	return block
}

// A directory stores child sources and sorted name records in separate
// streams. Subdirectories have a second source for their own name records.
func (b *imageBuilder) directory(n *inode) (source, source, error) {
	var entries []byte
	var metadata, pending [][]byte
	pendingSize := metaHeaderSize + metaIndexCount*metaIndexSize
	next := uint32(0)
	add := func(s source) {
		var packed [entrySize]byte
		s.put(packed[:])
		if next != 0 && next%entriesPerBlock == 0 {
			entries = append(entries, make([]byte, blockSize-pointerSize)...)
		}
		entries = append(entries, packed[:]...)
		next++
	}
	for _, child := range n.children {
		entry, meta := next, ^uint32(0)
		if child.Mode&Directory != 0 {
			dir, names, err := b.directory(child)
			if err != nil {
				return source{}, source{}, err
			}
			add(dir)
			meta = next
			add(names)
		} else {
			data, err := b.regular(child)
			if err != nil {
				return source{}, source{}, err
			}
			add(data)
		}
		record := directoryEntry(child, path.Base(child.Path), entry, meta)
		if len(pending) == metaIndexCount || pendingSize+len(record) > blockSize {
			metadata = append(metadata, metadataBlock(pending))
			pending = nil
			pendingSize = metaHeaderSize + metaIndexCount*metaIndexSize
		}
		pending = append(pending, record)
		pendingSize += len(record)
	}
	if len(pending) != 0 {
		metadata = append(metadata, metadataBlock(pending))
	}
	children, err := b.inline(blockDirectory, entries)
	if err != nil {
		return source{}, source{}, err
	}
	names, err := b.metadata(metadata)
	return children, names, err
}

func (b *imageBuilder) metadata(blocks [][]byte) (source, error) {
	s, first, err := b.blocks(b.newSource(0, uint64(len(blocks))*blockSize), uint32(len(blocks)))
	if err != nil {
		return source{}, err
	}
	for i, block := range blocks {
		b.addData(b.address(first+uint32(i)), block)
	}
	return s, nil
}
