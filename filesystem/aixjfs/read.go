package aixjfs

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/tinyrange/trex/storage"
)

type volume struct {
	src               storage.Reader
	fragment, ag, ipg int64
	length            int64
}

func (v volume) read(off int64, p []byte) error {
	if off < 0 || int64(len(p)) > v.length-off {
		return fmt.Errorf("JFS: read outside volume at %d", off)
	}
	_, err := io.ReadFull(io.NewSectionReader(v.src, off, int64(len(p))), p)
	return err
}

// ReadTree opens uncompressed JFS v3 or v3p, preserving link identity. File
// ranges refer to the input volume and can span direct and indirect pages.
func ReadTree(src storage.Reader) ([]Node, error) {
	v := volume{src: src, length: src.Size()}
	var h [64]byte
	if err := v.read(page, h[:]); err != nil {
		return nil, err
	}
	v.ag = int64(be.Uint32(h[8:]))
	v.fragment = page
	v.ipg = v.ag
	switch be.Uint32(h[:]) {
	case 0x43218765:
	case 0x65872143:
		if be.Uint32(h[48:]) != 1 || be.Uint32(h[60:]) != 0 {
			return nil, fmt.Errorf("JFS: unsupported v3p features")
		}
		v.fragment = int64(be.Uint32(h[52:]))
		v.ipg = int64(be.Uint32(h[56:]))
	default:
		return nil, fmt.Errorf("JFS: invalid superblock")
	}
	v.length = int64(be.Uint32(h[16:])) * 512
	if be.Uint16(h[20:]) != page || v.length > src.Size() || v.fragment < 512 || v.fragment > page || v.fragment&(v.fragment-1) != 0 || v.ag == 0 || v.ag > 16384 || v.ipg == 0 || v.ipg > 16384 {
		return nil, fmt.Errorf("JFS: invalid geometry")
	}
	type item struct {
		path string
		ino  uint32
	}
	stack := []item{{"/", 2}}
	seen := map[uint32]Node{}
	var nodes []Node
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if old, ok := seen[i.ino]; ok {
			if old.Mode&0170000 == 0040000 {
				return nil, fmt.Errorf("JFS: directory loop at %s", i.path)
			}
			old.Hardlink = old.Path
			old.Path = i.path
			nodes = append(nodes, old)
			continue
		}
		node, err := v.node(i.path, i.ino)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
		seen[i.ino] = node
		if node.Mode&0170000 != 0040000 {
			continue
		}
		if node.Data.Size()%512 != 0 {
			return nil, fmt.Errorf("JFS: unaligned directory %s", i.path)
		}
		names := map[string]bool{}
		for off := int64(0); off < node.Data.Size(); off += 512 {
			var sector [512]byte
			if _, err := node.Data.ReadAt(sector[:], off); err != nil {
				return nil, err
			}
			for p := sector[:]; len(p) > 0; {
				if len(p) < 8 {
					return nil, fmt.Errorf("JFS: truncated directory entry")
				}
				ino, n, s := be.Uint32(p), int(be.Uint16(p[4:])), int(be.Uint16(p[6:]))
				if n < 8 || n%4 != 0 || n > len(p) || ino != 0 && (s == 0 || s > 255 || s+8 >= n) {
					return nil, fmt.Errorf("JFS: invalid directory entry at %s+%d", i.path, off+int64(512-len(p)))
				}
				if ino != 0 {
					name := string(p[8 : 8+s])
					if strings.ContainsAny(name, "/\x00") || names[name] {
						return nil, fmt.Errorf("JFS: invalid name in %s", i.path)
					}
					names[name] = true
					if name != "." && name != ".." {
						stack = append(stack, item{strings.TrimSuffix(i.path, "/") + "/" + name, ino})
					}
				}
				p = p[n:]
			}
		}
	}
	return nodes, nil
}
func (v volume) node(path string, ino uint32) (Node, error) {
	g := int64(ino) / v.ipg
	off := g * v.ag * v.fragment
	if g == 0 {
		off = 32 * page
	}
	var d [128]byte
	n := Node{Path: path}
	if err := v.read(off+int64(ino)%v.ipg*128, d[:]); err != nil {
		return n, err
	}
	n.Mode = be.Uint32(d[4:])
	n.UID = be.Uint32(d[12:])
	n.GID = be.Uint32(d[16:])
	n.Time = be.Uint32(d[28:])
	size := int64(be.Uint32(d[20:]))
	switch n.Mode & 0170000 {
	case 0020000, 0060000:
		n.Device = be.Uint32(d[80:])
		return n, nil
	case 0010000, 0140000:
		return n, nil
	case 0120000:
		if size < 48 {
			n.Data = bytes.NewReader(d[80 : 80+size])
			return n, nil
		}
	case 0040000, 0100000:
	default:
		return n, fmt.Errorf("JFS: invalid mode %#o for %s", n.Mode, path)
	}
	const capacity = page / 4
	if size > v.length || size > capacity*capacity*page {
		return n, fmt.Errorf("JFS: invalid size of %s", path)
	}
	ptr := d[80:112]
	var root, indir [page]byte
	double := size > capacity*page
	if size > 8*page {
		if err := v.read(int64(be.Uint32(d[116:])&0xfffffff)*v.fragment, root[:]); err != nil {
			return n, err
		}
		ptr = root[:]
	}
	var r []storage.Range
	var zero [page]byte
	for i := int64(0); i*page < size; i++ {
		if double && i%capacity == 0 {
			p := i/capacity*8 + 4
			if p+4 > page {
				return n, fmt.Errorf("JFS: oversized double indirect file")
			}
			if err := v.read(int64(be.Uint32(root[p:])&0xfffffff)*v.fragment, indir[:]); err != nil {
				return n, err
			}
			ptr = indir[:]
		}
		raw := be.Uint32(ptr[i%capacity*4:])
		part := storage.Range{Source: v.src, Offset: int64(raw&0xfffffff) * v.fragment, Length: min(page, size-i*page)}
		if raw == 0 {
			part.Source = bytes.NewReader(zero[:])
		} else if part.Offset > v.length-part.Length || part.Length > page-int64(raw>>28&7)*v.fragment {
			return n, fmt.Errorf("JFS: inconsistent fragment for %s", path)
		}
		r = append(r, part)
	}
	f, err := storage.Compose(r...)
	n.Data = f
	return n, err
}
