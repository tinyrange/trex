// Physical image restore for single-volume Files-11 level 2 BACKUP savesets.
// Source FIDs are retained so the saved directory blocks remain authoritative.
package ods2

import (
	"bytes"
	"fmt"
	"io"

	"github.com/tinyrange/trex/archive/vmsbackup"
	"github.com/tinyrange/trex/storage"
)

type savedAttributes map[uint16][]byte

func attributes(list []vmsbackup.Attribute) (savedAttributes, error) {
	out := savedAttributes{}
	for _, a := range list {
		if _, ok := out[a.Kind]; ok {
			return nil, fmt.Errorf("duplicate image attribute %d", a.Kind)
		}
		out[a.Kind] = a.Data
	}
	return out, nil
}
func checkAttrs(a savedAttributes, fields map[uint16]int) error {
	for k, n := range fields {
		if len(a[k]) != n {
			return fmt.Errorf("invalid or missing image attribute %d", k)
		}
	}
	return nil
}
func finishBlock(b []byte)        { le.PutUint16(b[510:], checksum(b[:510])) }
func wordPair(b []byte, v uint32) { le.PutUint16(b, uint16(v>>16)); le.PutUint16(b[2:], uint16(v)) }
func fileSize(header []byte, allocated uint32, size int64) {
	wordPair(header[24:], allocated)
	wordPair(header[28:], uint32(size/512)+1)
	le.PutUint16(header[32:], uint16(size%512))
}
func mapHeader(header []byte, extents []Extent) {
	at := 200
	for _, e := range extents {
		if e.Blocks == 0 {
			continue
		}
		n := e.Blocks - 1
		le.PutUint16(header[at:], 0xc000|uint16(n>>16))
		le.PutUint16(header[at+2:], uint16(n))
		le.PutUint32(header[at+4:], e.LBN)
		at += 8
	}
	header[58] = byte((at - 200) / 2)
}
func imageHeader(e vmsbackup.Entry, a savedAttributes) ([]byte, error) {
	if err := checkAttrs(a, map[uint16]int{43: 2, 44: 6, 45: 6, 46: 4, 47: 4, 48: 2, 49: 2, 50: 1, 51: 4, 52: 32, 53: 2, 54: 8, 55: 8, 56: 8, 57: 8, 79: 4}); err != nil {
		return nil, err
	}
	if le.Uint16(a[43]) != 0x0201 || a[44][4] != 1 || a[45][4] != 0 {
		return nil, fmt.Errorf("unsupported multi-volume or non-ODS2 header")
	}
	end := bytes.LastIndexByte(e.Name, ']')
	if end < 0 || len(e.Name[end+1:]) > 86 {
		return nil, fmt.Errorf("invalid Files-11 name %q", e.Name)
	}
	h := make([]byte, 512)
	copy(h, []byte{40, 100, 255, 255})
	copy(h[6:], a[43])
	copy(h[8:], a[44])
	h[12] = 0
	copy(h[20:], a[52])
	copy(h[52:], a[51])
	copy(h[56:], a[49])
	h[59] = a[50][0]
	copy(h[60:], a[47])
	copy(h[64:], a[48])
	copy(h[66:], a[45])
	copy(h[76:], a[79])
	name := [86]byte{}
	for i := range name {
		name[i] = ' '
	}
	copy(name[:], e.Name[end+1:])
	copy(h[80:], name[:20])
	copy(h[134:], name[20:])
	copy(h[100:], a[53])
	for i := 0; i < 4; i++ {
		copy(h[102+i*8:], a[54+uint16(i)])
	}
	return h, nil
}

// RestoreImage builds a fresh cluster-size-one disk for the requested geometry.
// INDEXF, BITMAP, and the bad block map describe the newly allocated device.
// NOBACKUP paging/swap allocations are newly provisioned working storage.
func RestoreImage(source storage.Reader, sectors, tracks, cylinders uint32, additions ...FixedRecordFile) ([]byte, error) {
	if sectors == 0 || tracks == 0 || cylinders == 0 || sectors > 256 || tracks > 256 || cylinders > 65535 {
		return nil, fmt.Errorf("invalid disk geometry")
	}
	total64 := uint64(sectors) * uint64(tracks) * uint64(cylinders)
	if total64 < 8192 || total64 > 1<<20 {
		return nil, fmt.Errorf("disk must contain 8192..1048576 blocks")
	}
	total := uint32(total64)
	blocks, err := vmsbackup.ReadBlocks(source, vmsbackup.Limits{MaximumBlocks: 1000000, MaximumRecords: 1000000, MaximumBlockSize: 16 << 20})
	if err != nil {
		return nil, err
	}
	var vol savedAttributes
	for _, b := range blocks {
		for _, r := range b.Records {
			if r.Kind != 2 {
				continue
			}
			if vol != nil {
				return nil, fmt.Errorf("multiple image volumes")
			}
			buf := make([]byte, r.Data.Size())
			if _, err := r.Data.ReadAt(buf, 0); err != nil {
				return nil, err
			}
			list, err := vmsbackup.ParseAttributes(buf, 256)
			if err != nil {
				return nil, err
			}
			vol, err = attributes(list)
			if err != nil {
				return nil, err
			}
		}
	}
	if err := checkAttrs(vol, map[uint16]int{20: 2, 21: 12, 22: 12, 23: 12, 25: 4, 27: 2, 28: 2, 30: 8, 31: 1, 32: 1, 33: 2, 35: 2, 68: 496}); err != nil {
		return nil, err
	}
	if le.Uint16(vol[20]) != 0x0201 || string(vol[23]) != "DECFILE11B  " || le.Uint16(vol[35]) != 9 {
		return nil, fmt.Errorf("unsupported volume generation")
	}
	entries, err := vmsbackup.Files(blocks, 65535, 256)
	if err != nil {
		return nil, err
	}
	for _, addition := range additions {
		entries, err = insertRecord(entries, addition)
		if err != nil {
			return nil, err
		}
	}
	return buildImage(vol, entries, sectors, tracks, cylinders, total)
}

func buildImage(vol savedAttributes, entries []vmsbackup.Entry, sectors, tracks, cylinders, total uint32) ([]byte, error) {
	headers := map[uint32][]byte{}
	var highest uint32
	var bootID uint32
	for _, e := range entries {
		a, err := attributes(e.Attributes)
		if err != nil {
			return nil, err
		}
		h, err := imageHeader(e, a)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name, err)
		}
		id := fileID(h[8:]).Number
		if id == 0 || id > 65535 || headers[id] != nil {
			return nil, fmt.Errorf("invalid or duplicate file ID %d", id)
		}
		headers[id] = h
		highest = max(highest, id)
		if x := a[69]; len(x) != 0 {
			if len(x) != 4 || le.Uint32(x) != 1 || bootID != 0 {
				return nil, fmt.Errorf("unsupported boot-file designation")
			}
			bootID = id
		}
	}
	for _, id := range []uint32{1, 2, 3, 4, bootID} {
		if headers[id] == nil {
			return nil, fmt.Errorf("missing reserved or boot file %d", id)
		}
	}
	slots := (highest + 1024 + 4095) / 4096 * 4096
	indexBitmapBlocks := slots / 4096
	altHome := 2 + (tracks+1)*sectors
	altIndex := altHome + 1
	idxMap := altIndex + 1
	hdrBase := idxMap + indexBitmapBlocks
	next := hdrBase + slots
	bitmapBlocks := 1 + (total+4095)/4096
	if next+bitmapBlocks >= total {
		return nil, fmt.Errorf("insufficient disk for index and bitmaps")
	}
	disk := make([]byte, int(total)*512)
	block := func(n uint32) []byte { return disk[int(n)*512 : int(n+1)*512] }
	for i, id := range []uint32{1, altHome} {
		h := block(id)
		le.PutUint32(h, id)
		le.PutUint32(h[4:], altHome)
		le.PutUint32(h[8:], altIndex)
		copy(h[12:], vol[20])
		le.PutUint16(h[14:], 1)
		le.PutUint16(h[16:], uint16(2+i))
		le.PutUint16(h[18:], 3)
		le.PutUint16(h[20:], 4)
		le.PutUint16(h[22:], 5)
		le.PutUint32(h[24:], idxMap)
		le.PutUint32(h[28:], slots)
		le.PutUint16(h[32:], uint16(indexBitmapBlocks))
		le.PutUint16(h[34:], 9)
		copy(h[44:], vol[25])
		copy(h[52:], vol[27])
		copy(h[54:], vol[28])
		le.PutUint16(h[58:], checksum(h[:58]))
		copy(h[60:], vol[30])
		h[68], h[69] = vol[31][0], vol[32][0]
		copy(h[70:], vol[33])
		copy(h[456:], vol[30][:4])
		copy(h[460:], vol[22])
		copy(h[472:], vol[21])
		copy(h[484:], vol[22])
		copy(h[496:], vol[23])
		finishBlock(h)
	}
	boot := block(0)
	copy(boot, vol[68])
	length := 4 + indexBitmapBlocks + slots
	mapHeader(headers[1], []Extent{{0, 2}, {altHome, length - 2}})
	fileSize(headers[1], length, int64(length)*512)
	le.PutUint32(headers[1][76:], length+1)
	mapHeader(headers[2], []Extent{{next, bitmapBlocks}})
	fileSize(headers[2], bitmapBlocks, int64(bitmapBlocks)*512)
	le.PutUint32(headers[2][76:], bitmapBlocks+1)
	scb := block(next)
	copy(scb, []byte{1, 2, 1, 0})
	for i, x := range []uint32{total, 1, sectors, tracks, cylinders} {
		le.PutUint32(scb[4+i*4:], x)
	}
	le.PutUint16(scb[54:], 3)
	finishBlock(scb)
	freeMap := disk[(next+1)*512 : (next+bitmapBlocks)*512]
	next += bitmapBlocks
	fileSize(headers[3], 0, 0)
	le.PutUint32(headers[3][76:], 1)
	for _, e := range entries {
		a, _ := attributes(e.Attributes)
		id := fileID(a[44]).Number
		if id <= 3 {
			continue
		}
		h := headers[id]
		count := le.Uint32(a[46])
		if count > total-next || e.Size > int64(count)*512 {
			return nil, fmt.Errorf("invalid allocation or disk full at %s", e.Name)
		}
		if e.MissingContents && (le.Uint32(a[51])&2 == 0 || !(bytes.HasSuffix(e.Name, []byte("]PAGEFILE.SYS;1")) || bytes.HasSuffix(e.Name, []byte("]SWAPFILE.SYS;1")))) {
			return nil, fmt.Errorf("unavailable saved payload %s", e.Name)
		}
		if !e.MissingContents && e.Size > 0 {
			out := disk[int64(next)*512 : int64(next)*512+e.Size]
			n, err := e.Data.ReadAt(out, 0)
			if n != len(out) || err != nil && err != io.EOF {
				return nil, fmt.Errorf("incomplete file %s", e.Name)
			}
		}
		mapHeader(h, []Extent{{next, count}})
		fileSize(h, count, e.Size)
		if id == bootID {
			le.PutUint16(boot[4:], uint16(next>>16))
			le.PutUint16(boot[6:], uint16(next))
		}
		next += count
	}
	for id, h := range headers {
		finishBlock(h)
		copy(block(hdrBase+id-1), h)
		bit := id - 1
		block(idxMap + bit/4096)[bit%4096/8] |= 1 << (bit % 8)
	}
	copy(block(altIndex), headers[1])
	// A set storage-bitmap bit is a free cluster; the index bitmap has the opposite polarity.
	for i := uint32(2); i < total; i++ {
		if i < altHome || i >= next {
			freeMap[i/8] |= 1 << (i % 8)
		}
	}
	return disk, nil
}
