package power

import (
	"fmt"

	"github.com/tinyrange/trex/block"
)

// An AF disk image is a byte stream of 520-byte sectors: 512 data bytes
// followed by the sector's eight SLS metadata bytes. A backing device may
// itself use 512-byte host blocks. Only complete physical sectors are exposed.
type citrineDiskImage struct{ block.Device }

func (d citrineDiskImage) Geometry() block.Geometry {
	g := d.Device.Geometry()
	g.Size -= g.Size % 520
	g.LogicalBlockSize, g.PhysicalBlockSize, g.MinimumTransfer = 520, 520, 520
	return g
}

func (d citrineDiskImage) Capabilities() block.Capabilities {
	c := d.Device.Capabilities()
	c.Trim, c.Extents, c.Prefetch = false, false, false
	return c
}

func (d citrineDiskImage) ZeroAt(off, length int64) error {
	z, ok := d.Device.(block.Zeroer)
	if !ok || !d.Device.Capabilities().Zero {
		return fmt.Errorf("Citrine disk cannot zero sectors")
	}
	return z.ZeroAt(off, length)
}

func (d citrineDiskImage) WriteAt(p []byte, off int64) (int, error) {
	w, ok := d.Device.(block.Writer)
	if !ok || !d.Device.Capabilities().Writable {
		return 0, fmt.Errorf("Citrine disk is read-only")
	}
	return w.WriteAt(p, off)
}

func (d citrineDiskImage) Flush() error {
	f, ok := d.Device.(block.Flusher)
	if !ok {
		return fmt.Errorf("Citrine disk cannot flush")
	}
	return f.Flush()
}

// IOADL flag 02 distinguishes a sector-header buffer from a payload buffer.
// Validate both streams independently before modifying any destination.
func citrineSeparateDMA(parts []citrineDMAPart, n int) (bool, error) {
	headerBytes := 0
	for _, part := range parts {
		if part.header {
			headerBytes += part.size
		}
	}
	if headerBytes == 0 {
		return false, nil
	}
	if n%520 != 0 || headerBytes != n/520*8 {
		return false, fmt.Errorf("Citrine invalid sector header transfer %d/%d", headerBytes, n)
	}
	return true, nil
}

func citrineDiskWire(data []byte, parts []citrineDMAPart, intoGuest bool) []byte {
	raw := make([]byte, len(data))
	header, payload := 0, 0
	pos := 0
	for _, part := range parts {
		for done := 0; done < part.size; {
			width, base, cursor := 512, 0, &payload
			if part.header {
				width, base, cursor = 8, 512, &header
			}
			at := (*cursor/width)*520 + base + *cursor%width
			n := min(part.size-done, width-*cursor%width)
			if intoGuest {
				copy(raw[pos:pos+n], data[at:at+n])
			} else {
				copy(raw[at:at+n], data[pos:pos+n])
			}
			*cursor += n
			done += n
			pos += n
		}
	}
	return raw
}
