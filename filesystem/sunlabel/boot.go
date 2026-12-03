package sunlabel

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/filesystem/ufs"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// BootBlock installs the SunOS 4 Sun-3, Sun-4 or Sun386i disk bootstrap. The JMP at byte zero
// skips 64 packed (24-bit sector, 8-bit count) records, file size and sum.
// Addresses are relative to the UFS partition selected by the boot monitor.
func BootBlock(proto, root starfile.File) ([]byte, error) {
	be := binary.BigEndian
	var hdr [32]byte
	if _, err := starfile.ReadFullAt(proto, hdr[:], 0); err != nil {
		return nil, err
	}
	var order binary.ByteOrder = be
	table := 4
	maxRun := uint32(255)
	var code []byte
	var err error
	if binary.LittleEndian.Uint16(hdr[:]) == 0x14c {
		code, err = i386Primary(proto, hdr[:])
		order, table = binary.LittleEndian, 7
		// The standalone SCSI reader has an 8 KiB transfer buffer.
		maxRun = 8192 / 512
	} else {
		code, err = sunOMagicPrimary(proto, hdr[:])
	}
	if err != nil {
		return nil, err
	}
	vol, err := ufs.Open(root, 100000, 1000000)
	if err != nil {
		return nil, err
	}
	for _, e := range vol.Entries {
		if e.Path != "/boot" || e.Kind != "file" {
			continue
		}
		extents, err := filesystem.BackingExtents(e.Data)
		if err != nil {
			return nil, err
		}
		size := e.Data.Size()
		if size <= 0 || size > 63*255*512 {
			return nil, fmt.Errorf("sun bootblock: loader too large or empty")
		}
		clear(code[table : table+264])
		var mapped int64
		var sectors []uint32
		for _, ex := range extents {
			if ex.Start != mapped || ex.Start%512 != 0 || ex.Offset%512 != 0 || ex.File != root {
				return nil, fmt.Errorf("sun bootblock: sparse or unaligned loader")
			}
			for i := int64(0); i < ex.Size; i += 512 {
				sector := (ex.Offset + i) / 512
				if sector > 0xffffff {
					return nil, fmt.Errorf("sun bootblock: sector exceeds 24 bits")
				}
				if k := len(sectors) - 1; k >= 0 && sectors[k]&255 < maxRun && int64(sectors[k]>>8)+int64(sectors[k]&255) == sector {
					sectors[k]++
				} else {
					sectors = append(sectors, uint32(sector)<<8|1)
				}
			}
			mapped += ex.Size
		}
		if mapped != size || len(sectors) > 63 {
			return nil, fmt.Errorf("sun bootblock: loader exceeds extent table or contains holes")
		}
		for i, word := range sectors {
			if order == binary.LittleEndian {
				word = word>>8 | word<<24
			}
			order.PutUint32(code[table+i*4:], word)
		}
		data := make([]byte, (size+3)&^3)
		if _, err := starfile.ReadFullAt(e.Data, data[:size], 0); err != nil {
			return nil, err
		}
		var sum uint32
		for off := 0; off < len(data); off += 4 {
			sum += order.Uint32(data[off:])
		}
		order.PutUint32(code[table+256:], uint32(size))
		order.PutUint32(code[table+260:], sum)
		return code, nil
	}
	return nil, fmt.Errorf("sun bootblock: missing regular /boot")
}

func sunOMagicPrimary(proto starfile.File, hdr []byte) ([]byte, error) {
	be := binary.BigEndian
	n := int64(be.Uint32(hdr[4:])) + int64(be.Uint32(hdr[8:]))
	magic := be.Uint32(hdr[:])
	if (magic != 0x00020107 && magic != 0x01030107) || n < 0x10c || n > 15*512 || n > proto.Size()-32 {
		return nil, fmt.Errorf("sun bootblock: invalid Sun OMAGIC prototype")
	}
	code := make([]byte, n)
	if _, err := starfile.ReadFullAt(proto, code, 32); err != nil {
		return nil, err
	}
	branch := be.Uint32(code)
	if magic == 0x00020107 && branch != 0x4efa010a || magic == 0x01030107 && branch != 0x30800043 {
		return nil, fmt.Errorf("sun bootblock: unsupported block table")
	}
	return code, nil
}

// The Sun386i prototype is a standalone i386 COFF executable. Install its
// initialized sections in their linked positions, omitting BSS and comments.
func i386Primary(proto starfile.File, h []byte) ([]byte, error) {
	le := binary.LittleEndian
	n, optional := int(le.Uint16(h[2:])), int(le.Uint16(h[16:]))
	if n < 2 || n > 32 || optional != 28 || le.Uint16(h[20:]) != 0x107 {
		return nil, fmt.Errorf("sun bootblock: invalid i386 COFF prototype")
	}
	var code []byte
	var base uint32
	var hasText, hasData bool
	for i := 0; i < n; i++ {
		var section [40]byte
		if _, err := starfile.ReadFullAt(proto, section[:], int64(20+optional+40*i)); err != nil {
			return nil, err
		}
		address, size, pos := le.Uint32(section[8:]), le.Uint32(section[16:]), le.Uint32(section[20:])
		name := string(bytes.TrimRight(section[:8], "\x00"))
		switch name {
		case ".text":
			if hasText {
				return nil, fmt.Errorf("sun bootblock: duplicate COFF text")
			}
			hasText, base = true, address
		case ".data":
			if !hasText || hasData {
				return nil, fmt.Errorf("sun bootblock: invalid COFF section order")
			}
			hasData = true
		default:
			continue
		}
		if le.Uint16(section[32:]) != 0 {
			return nil, fmt.Errorf("sun bootblock: unresolved relocations in %q", name)
		}
		if address < base || uint64(address-base)+uint64(size) > 15*512 || int(address-base) < len(code) || pos == 0 {
			return nil, fmt.Errorf("sun bootblock: invalid i386 section %q", name)
		}
		start := int(address - base)
		code = append(code, make([]byte, start+int(size)-len(code))...)
		if _, err := starfile.ReadFullAt(proto, code[start:], int64(pos)); err != nil {
			return nil, err
		}
	}
	if !hasData || len(code) < 271 || !bytes.Equal(code[:7], []byte{0xfa, 0xfc, 0xe9, 9, 1, 0, 0}) {
		return nil, fmt.Errorf("sun bootblock: missing Sun386i sector table")
	}
	return code, nil
}

func BootBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var proto, root starfile.File
	if err := starlark.UnpackArgs("sun_bootblock", args, kwargs, "prototype", &proto, "root", &root); err != nil {
		return nil, err
	}
	code, err := BootBlock(proto, root)
	if err != nil {
		return nil, err
	}
	return starlark.Bytes(code), nil
}
