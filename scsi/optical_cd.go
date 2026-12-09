package scsi

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
)

const (
	cdDataBytes  = 2048
	cdFrameBytes = 2352
	cdDataEnd    = 16 + cdDataBytes
	cdParityP    = cdDataEnd + 12
	cdParityQ    = cdParityP + 172
)

func (d *Optical) readCD(cdb []byte, phased *storage.Reader) (Result, error) {
	if d.sectorSize == 0 {
		return d.check(5, 0x20, 0), nil
	}
	sectorType := (cdb[1] >> 2) & 7
	if cdb[1]&^byte(0x1c) != 0 || sectorType > 5 || cdb[9]&7 != 0 || cdb[10] != 0 {
		return d.check(5, 0x24, 0), nil
	}
	if sectorType != 0 && sectorType != 2 {
		return d.check(5, 0x64, 0), nil
	}
	lba := int64(binary.BigEndian.Uint32(cdb[2:6]))
	count := int64(cdb[6])<<16 | int64(binary.BigEndian.Uint16(cdb[7:9]))
	sectors := d.media.Geometry().Size / cdDataBytes
	if count == 0 {
		return Result{}, nil
	}
	if lba >= sectors || count > sectors-lba {
		return d.check(5, 0x21, 0), nil
	}
	flags := cdb[9]
	frameSize := mode1SectorSize(flags)
	if frameSize == 0 {
		return Result{}, nil
	}
	var data storage.Reader
	if frameSize == cdDataBytes {
		data = io.NewSectionReader(d.media, lba*cdDataBytes, count*cdDataBytes)
	} else {
		// The Mode 1 header has two BCD minute digits.
		if flags&0x28 != 0 && lba+count-1+150 >= 100*4500 {
			return d.check(5, 0x21, 0), nil
		}
		data = mode1ReadView{source: d.media, lba: lba, count: count, frameSize: frameSize, flags: flags}
	}
	if data.Size() > 1<<20 {
		if phased == nil {
			return Result{}, fmt.Errorf("scsi: optical transfer exceeds advertised 1MiB")
		}
		*phased = data
		return Result{}, nil
	}
	payload := make([]byte, data.Size())
	if result := d.ReadPhase(data, payload, 0); result.Status != 0 {
		return result, nil
	}
	return Result{Data: payload}, nil
}

// Mode 1 has a four-byte header and no subheader. Header code 2 requests
// only the subheader. Codes 1 and 3 include the four-byte header.
func mode1SectorSize(flags byte) int64 {
	var size int64
	if flags&0x80 != 0 {
		size += 12
	}
	if flags&0x20 != 0 {
		size += 4
	}
	if flags&0x10 != 0 {
		size += cdDataBytes
	}
	if flags&0x08 != 0 {
		size += cdFrameBytes - cdDataEnd
	}
	return size
}

type mode1ReadView struct {
	source                io.ReaderAt
	lba, count, frameSize int64
	flags                 byte
}

func (v mode1ReadView) Size() int64 { return v.count * v.frameSize }

func (v mode1ReadView) ReadAt(data []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, fmt.Errorf("scsi: negative CD frame offset")
	}
	requested := len(data)
	written := 0
	for len(data) > 0 && offset < v.Size() {
		lba := v.lba + offset/v.frameSize
		var frame [cdFrameBytes]byte
		if v.flags&0x18 != 0 {
			n, err := v.source.ReadAt(frame[16:cdDataEnd], lba*cdDataBytes)
			if err != nil {
				return written, err
			}
			if n != cdDataBytes {
				return written, io.ErrUnexpectedEOF
			}
		}
		completeMode1Frame(&frame, uint64(lba), v.flags&0x08 != 0)
		selected := frame[:0]
		// The selected slices are copied from low to high offsets. Their
		// cumulative length never reaches any source slice still to be copied.
		if v.flags&0x80 != 0 {
			selected = append(selected, frame[:12]...)
		}
		if v.flags&0x20 != 0 {
			selected = append(selected, frame[12:16]...)
		}
		if v.flags&0x10 != 0 {
			selected = append(selected, frame[16:cdDataEnd]...)
		}
		if v.flags&0x08 != 0 {
			selected = append(selected, frame[cdDataEnd:]...)
		}
		n := copy(data, selected[offset%v.frameSize:])
		data = data[n:]
		written += n
		offset += int64(n)
	}
	if written != requested {
		return written, io.EOF
	}
	return written, nil
}

// ECMA-130 Mode 1 EDC and the two interleaved Reed-Solomon parity fields are
// calculated over the descrambled sector reported by the CD drive.
func completeMode1Frame(frame *[cdFrameBytes]byte, lba uint64, parity bool) {
	for i := 1; i < 11; i++ {
		frame[i] = 0xff
	}
	msf, _ := tocMSF(lba)
	for i, value := range msf {
		frame[12+i] = value/10<<4 | value%10
	}
	frame[15] = 1
	if !parity {
		return
	}
	var edc uint32
	for _, value := range frame[:cdDataEnd] {
		edc = (edc >> 8) ^ mode1EDC[byte(edc)^value]
	}
	binary.LittleEndian.PutUint32(frame[cdDataEnd:], edc)
	writeCDParity(frame[cdParityP:cdParityQ], frame[12:cdParityP], 86, 24, 2, 86)
	writeCDParity(frame[cdParityQ:], frame[12:cdParityQ], 52, 43, 86, 88)
}

var mode1EDC = func() (table [256]uint32) {
	for i := range table {
		value := uint32(i)
		for bit := 0; bit < 8; bit++ {
			polynomial := uint32(0xd8018001) * (value & 1)
			value = (value >> 1) ^ polynomial
		}
		table[i] = value
	}
	return table
}()

func cdGFMulX(value byte) byte {
	return (value << 1) ^ (0x1d * (value >> 7))
}

var cdGFDivideOnePlusX = func() (table [256]byte) {
	for i := range table {
		value := byte(i)
		table[value^cdGFMulX(value)] = value
	}
	return table
}()

func writeCDParity(parity, data []byte, rows, symbols, rowStride, symbolStride int) {
	for row := 0; row < rows; row++ {
		index := row/2*rowStride + row%2
		var weighted, sum byte
		for symbol := 0; symbol < symbols; symbol++ {
			value := data[index]
			weighted = cdGFMulX(weighted ^ value)
			sum ^= value
			index = (index + symbolStride) % len(data)
		}
		first := cdGFDivideOnePlusX[cdGFMulX(weighted)^sum]
		parity[row], parity[row+rows] = first, first^sum
	}
}
