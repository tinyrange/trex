package sunprom

import (
	"encoding/binary"
	"fmt"
	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/emulator/cpu"
)

// DiskRequest handles monitor open/strategy operations on one labelled disk.
// The 68k ABI aligns longs on two bytes; the SPARC ABI aligns them on four.
func DiskRequest(mem cpu.Memory, disk block.Device, req, rw uint32, open, sparc bool) (uint32, error) {
	base := 10
	if sparc {
		base = 12
	}
	var ioReq [44]byte
	if err := mem.ReadMemory(uint64(req), ioReq[:base+32], cpu.Read); err != nil {
		return 0, err
	}
	be := binary.BigEndian
	if be.Uint32(ioReq[base:]) != 0 || be.Uint32(ioReq[base+4:]) != 0 {
		return ^uint32(0), nil
	}
	part := be.Uint32(ioReq[base+8:])
	if part > 7 {
		return ^uint32(0), nil
	}
	var label [512]byte
	if _, err := disk.ReadAt(label[:], 0); err != nil {
		return 0, err
	}
	if be.Uint16(label[508:]) != 0xdabe {
		return ^uint32(0), nil
	}
	entry := label[444+8*part:]
	partSize := be.Uint32(entry[4:])
	if partSize == 0 {
		return ^uint32(0), nil
	}
	if open {
		return 0, nil
	} // open
	var err error
	bn, addr, n := be.Uint32(ioReq[base+20:]), be.Uint32(ioReq[base+24:]), be.Uint32(ioReq[base+28:])
	if n > 8<<20 || uint64(bn)*512+uint64(n) > uint64(partSize)*512 || uint64(addr)+uint64(n) > 1<<32 {
		return ^uint32(0), nil
	}
	cylinder := int64(be.Uint16(label[436:])) * int64(be.Uint16(label[438:]))
	offset := (int64(be.Uint32(entry))*cylinder + int64(bn)) * 512
	buf := make([]byte, n)
	switch rw {
	case 1:
		if _, err = disk.ReadAt(buf, offset); err == nil {
			err = mem.WriteMemory(uint64(addr), buf)
		}
	case 2:
		w, ok := disk.(block.Writer)
		if !ok {
			return ^uint32(0), nil
		}
		if err = mem.ReadMemory(uint64(addr), buf, cpu.Read); err == nil {
			_, err = w.WriteAt(buf, offset)
		}
	default:
		return 0, fmt.Errorf("sun monitor: unknown strategy request %d", rw)
	}
	return n, err
}
