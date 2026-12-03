package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// FixedIndexRows reads the fixed-width records of an RS540 format-0401
// MACHINDX. Node text addresses are relative to their 64 KiB window.
func FixedIndexRows(primary []byte, base uint64, control, width int) ([][]byte, error) {
	be := binary.BigEndian
	if base == 0 || base&0xffffff != 0 || len(primary) > 1<<24 || control < 0 || control > len(primary)-0x300 ||
		width < 1 || width > 4096 {
		return nil, fmt.Errorf("ibmi index: invalid fixed index geometry")
	}
	h := primary[control:]
	root, count := be.Uint64(h[0x80:]), be.Uint64(h[0x18:])
	if be.Uint64(h) != 0xeaea0401 || be.Uint64(h[8:]) != 0xd4c1c3c8c9d5c4e7 || be.Uint64(h[0x2c0:]) != base ||
		count > uint64(len(primary)/3) || count > (1<<25)/uint64(width) || (root == 0) != (count == 0) {
		return nil, fmt.Errorf("ibmi index: invalid 0401 control")
	}
	if count == 0 {
		return nil, nil
	}
	if root < base || root-base >= uint64(len(primary)) {
		return nil, fmt.Errorf("ibmi index: root outside segment")
	}
	nodeText := func(at int) ([]byte, error) {
		if at < PageBytes || at > len(primary)-3 {
			return nil, fmt.Errorf("ibmi index: text node outside segment")
		}
		ptr := int(be.Uint16(primary[at+1:]))
		pos, n := at&^0xffff|ptr, int(primary[at])+1
		if ptr == 0 || pos > len(primary)-n {
			return nil, fmt.Errorf("ibmi index: invalid text link")
		}
		return primary[pos : pos+n], nil
	}
	type cursor struct {
		at, prev int
		prefix   []byte
	}
	first := int(root - base)
	stack := []cursor{{first, first, nil}}
	seen := make(map[int]bool)
	rows := make([][]byte, 0, int(count))
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		at := node.at
		if at < PageBytes || at > len(primary)-3 || seen[at] {
			return nil, fmt.Errorf("ibmi index: repeated or invalid node at %#x", at)
		}
		seen[at] = true
		op, arg := primary[at], int(be.Uint16(primary[at+1:]))
		switch op & 0xc0 {
		case 0xc0:
			next := arg << 8
			stack = append(stack, cursor{next, next, node.prefix})
		case 0x80:
			next := node.prev ^ arg
			prefix := node.prefix
			if op&0x10 == 0 {
				part, err := nodeText(next + 6)
				if err != nil {
					return nil, err
				}
				if len(prefix)+len(part) >= width {
					return nil, fmt.Errorf("ibmi index: oversized record prefix")
				}
				prefix = append(bytes.Clone(prefix), part...)
			}
			stack = append(stack, cursor{next + 3, at, prefix}, cursor{next, at, prefix})
		default:
			if op == 0x60 && arg == 0 {
				continue
			}
			part, err := nodeText(at)
			if err != nil {
				return nil, err
			}
			if len(node.prefix)+len(part) != width || len(rows) >= int(count) {
				return nil, fmt.Errorf("ibmi index: inconsistent terminal length or count")
			}
			rows = append(rows, append(bytes.Clone(node.prefix), part...))
		}
	}
	if len(rows) != int(count) {
		return nil, fmt.Errorf("ibmi index: decoded %d of %d records", len(rows), count)
	}
	return rows, nil
}
