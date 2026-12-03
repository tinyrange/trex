package scsi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/tinyrange/trex/block"
	blockstar "github.com/tinyrange/trex/block/star"
)

type verifyDiskMedia struct {
	block.Device
	corrupt, failRead bool
	reads, writes     int
}

func (d *verifyDiskMedia) ReadAt(p []byte, off int64) (int, error) {
	d.reads++
	if d.failRead {
		return 0, errors.New("unreadable medium")
	}
	return d.Device.ReadAt(p, off)
}

func (d *verifyDiskMedia) WriteAt(p []byte, off int64) (int, error) {
	d.writes++
	if d.corrupt {
		p = bytes.Clone(p)
		p[0] ^= 1
	}
	return d.Device.(block.Writer).WriteAt(p, off)
}

func TestDiskWriteAndVerifyReadsActualStorage(t *testing.T) {
	base, _ := block.NewZeroDevice(2<<20, 512)
	overlay, _ := blockstar.NewOverlayDevice(base, 2<<20, 4096)
	media := &verifyDiskMedia{Device: overlay}
	d, _ := NewDisk(media, DiskIdentity{})
	cdb := make([]byte, 10)
	cdb[0] = 0x2e
	binary.BigEndian.PutUint32(cdb[2:], 9)
	binary.BigEndian.PutUint16(cdb[7:], 256)
	want := bytes.Repeat([]byte{0x5a}, 256*512)
	p, err := d.Prepare(0, cdb, want)
	if err != nil || p.Result().Status != 0 || media.writes != 0 || media.reads != 0 {
		t.Fatal("verification must follow committed writes", err)
	}
	if err = p.Complete(); err != nil || media.writes != 1 || media.reads != 2 {
		t.Fatal("missing bounded readback", err, media.writes, media.reads)
	}
	got := make([]byte, len(want))
	overlay.ReadAt(got, 9*512)
	if !bytes.Equal(got, want) {
		t.Fatal("write and verify bytes not stored")
	}
	cdb[1] = 2 // BYTCHK=1 compares backing bytes, not the input buffer.
	media.corrupt = true
	if _, err = d.Execute(cdb, want); err == nil {
		t.Fatal("corrupt write was reported verified")
	}
	media.corrupt, media.failRead = false, true
	cdb[1] = 0 // Medium verification must also really read.
	if _, err = d.Execute(cdb, want); err == nil {
		t.Fatal("unreadable written medium was reported verified")
	}
	media.failRead = false
	for _, flags := range []byte{4, 6, 8, 0x20} {
		before := media.writes
		cdb[1] = flags
		r, err := d.Execute(cdb, want)
		if err != nil || r.Status != 2 || r.Sense[12] != 0x24 || media.writes != before {
			t.Fatal("unsupported verify flags changed storage", flags, err)
		}
	}
}

func TestDiskPreparedWritesBoundsAndSense(t *testing.T) {
	base, _ := block.NewZeroDevice(64<<30, 512)
	media, err := blockstar.NewOverlayDevice(base, 1<<20, 4096)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDisk(media, DiskIdentity{"TEST", "Direct Disk", "1234", "serial"})
	if err != nil {
		t.Fatal(err)
	}
	cdb := make([]byte, 16)
	cdb[0] = 0x2a
	binary.BigEndian.PutUint32(cdb[2:], uint32((64<<30)/512-1))
	binary.BigEndian.PutUint16(cdb[7:], 1)
	want := bytes.Repeat([]byte{0x5a}, 512)
	p, err := d.Prepare(0, cdb, want)
	if err != nil || p.Result().Status != 0 {
		t.Fatalf("prepare: %v %+v", err, p)
	}
	got := make([]byte, 512)
	media.ReadAt(got, (64<<30)-512)
	if !bytes.Equal(got, make([]byte, 512)) {
		t.Fatal("prepare wrote before completion")
	}
	want[0] = 9
	if err := p.Complete(); err != nil {
		t.Fatal(err)
	}
	if p.Complete() == nil {
		t.Fatal("completed twice")
	}
	cdb[0] = 0x28
	r, err := d.Execute(cdb, nil)
	if err != nil || len(r.Data) != 512 || r.Data[0] != 0x5a {
		t.Fatalf("backed read: %v %+v", err, r)
	}
	cdb[0] = 0x2a
	binary.BigEndian.PutUint16(cdb[7:], 2)
	r, err = d.Execute(cdb, bytes.Repeat([]byte{7}, 1024))
	if err != nil || r.Status != 2 || r.Sense[12] != 0x21 {
		t.Fatal("write beyond end accepted")
	}
	media.ReadAt(got, (64<<30)-512)
	if got[0] != 0x5a {
		t.Fatal("invalid write changed disk")
	}
	r, err = d.Execute([]byte{3, 0, 0, 0, 18, 0}, nil)
	if err != nil || r.Data[12] != 0x21 {
		t.Fatal("request sense lost failure")
	}
	r, _ = d.Execute([]byte{3, 0, 0, 0, 18, 0}, nil)
	if r.Data[12] != 0 {
		t.Fatal("request sense did not consume sense")
	}
	cdb[0] = 0x2a
	binary.BigEndian.PutUint16(cdb[7:], 1)
	r, err = d.Execute(cdb, []byte{1})
	if err != nil || r.Status != 2 || r.Sense[12] != 0x1a {
		t.Fatal("short data-out accepted")
	}
	readonly, _ := NewDisk(base, DiskIdentity{})
	r, err = readonly.Execute(cdb, make([]byte, 512))
	if err != nil || r.Status != 2 || r.Sense[2] != 7 {
		t.Fatal("read-only target accepted write")
	}
}

func TestDiskCapacityIdentityAndReservations(t *testing.T) {
	base, _ := block.NewZeroDevice(64<<30, 512)
	d, _ := NewDisk(base, DiskIdentity{"TEST", "Direct Disk", "0001", "abc"})
	r, err := d.Execute([]byte{0x12, 0, 0, 0, 96, 0}, nil)
	if err != nil || r.Data[0] != 0 || string(r.Data[8:16]) != "TEST    " || string(r.Data[16:32]) != "Direct Disk     " {
		t.Fatal("direct-access identity")
	}
	for _, page := range []byte{0xfa, 0xb1, 0xff} {
		r, err = d.Execute([]byte{0x12, 1, page, 0, 255, 0}, nil)
		if err != nil || r.Status != 2 || len(r.Data) != 0 || r.Sense[2] != 5 || r.Sense[12] != 0x24 {
			t.Fatalf("unadvertised VPD%02x: %+v %v", page, r, err)
		}
	}
	r, err = d.Execute([]byte{0x12, 1, 0x83, 0, 255, 0}, nil)
	if err != nil || string(r.Data[8:16]) != "TEST    " || int(r.Data[7]) != len(r.Data)-8 {
		t.Fatal("T10 identifier framing")
	}
	r, _ = d.Execute([]byte{0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0}, nil)
	if binary.BigEndian.Uint32(r.Data) != (64<<30)/512-1 || binary.BigEndian.Uint32(r.Data[4:]) != 512 {
		t.Fatal("real capacity")
	}
	cmd := make([]byte, 16)
	cmd[0], cmd[1] = 0x9e, 0x10
	binary.BigEndian.PutUint32(cmd[10:], 32)
	r, err = d.Execute(cmd, nil)
	if err != nil || binary.BigEndian.Uint64(r.Data) != (64<<30)/512-1 {
		t.Fatal("capacity16")
	}
	cmd = make([]byte, 10)
	cmd[0] = 0x56
	p, _ := d.Prepare(7, cmd, nil)
	p.Complete()
	p, _ = d.Prepare(8, make([]byte, 6), nil)
	if p.Result().Status != 0x18 {
		t.Fatal("reservation owner not enforced")
	}
	cmd[0] = 0x57
	p, _ = d.Prepare(8, cmd, nil)
	p.Complete()
	if !d.reserved {
		t.Fatal("non-owner released disk")
	}
	p, _ = d.Prepare(7, cmd, nil)
	p.Complete()
	if d.reserved {
		t.Fatal("owner release failed")
	}
	if _, err := NewDisk(base, DiskIdentity{Vendor: "toolongvendor"}); err == nil {
		t.Fatal("identity silently truncated")
	}
}

func TestDiskWriteSameBackedPatternAndZero(t *testing.T) {
	base, _ := block.NewZeroDevice(2<<20, 512)
	media, _ := blockstar.NewOverlayDevice(base, 2<<20, 4096)
	d, _ := NewDisk(media, DiskIdentity{})
	cdb := make([]byte, 16)
	cdb[0] = 0x93
	binary.BigEndian.PutUint64(cdb[2:], 3)
	binary.BigEndian.PutUint32(cdb[10:], 2048)
	pattern := make([]byte, 512)
	for i := range pattern {
		pattern[i] = byte(i * 7)
	}
	p, err := d.Prepare(0, cdb, pattern)
	if err != nil || p.Result().Status != 0 {
		t.Fatal("prepare repeat", err)
	}
	got := make([]byte, 512)
	media.ReadAt(got, 3*512)
	if !bytes.Equal(got, make([]byte, 512)) {
		t.Fatal("prepared repeat changed disk")
	}
	if err = p.Complete(); err != nil {
		t.Fatal(err)
	}
	for _, lba := range []int64{3, 130, 2050} {
		media.ReadAt(got, lba*512)
		if !bytes.Equal(got, pattern) {
			t.Fatal("repeated pattern missing", lba)
		}
	}
	media.ReadAt(got, 2051*512)
	if !bytes.Equal(got, make([]byte, 512)) {
		t.Fatal("write same exceeded range")
	}
	r, err := d.Execute(cdb, make([]byte, 512))
	if err != nil || r.Status != 0 {
		t.Fatal("zero repeat", err)
	}
	media.ReadAt(got, 2050*512)
	if !bytes.Equal(got, make([]byte, 512)) {
		t.Fatal("zero repeat did not clear bytes")
	}
	// NDOB supplies the genuine zero initialization pattern without data-out.
	cdb[1] = 1
	binary.BigEndian.PutUint64(cdb[2:], 4095)
	binary.BigEndian.PutUint32(cdb[10:], 0)
	r, err = d.Execute(cdb, nil)
	if err != nil || r.Status != 0 {
		t.Fatal("zero-count NDOB through last LBA", err)
	}
	binary.BigEndian.PutUint32(cdb[10:], 2)
	r, err = d.Execute(cdb, nil)
	if err != nil || r.Status != 2 || r.Sense[12] != 0x21 {
		t.Fatal("bad repeat range accepted")
	}
	cdb[1] = 8
	binary.BigEndian.PutUint32(cdb[10:], 1)
	r, err = d.Execute(cdb, pattern)
	if err != nil || r.Status != 2 || r.Sense[12] != 0x24 {
		t.Fatal("unsupported thin provisioning claimed")
	}
	short := []byte{0x41, 0, 0, 0, 0, 2, 0, 0, 3, 0}
	if n, err := d.DataOutSize(short); err != nil || n != 512 {
		t.Fatalf("WRITE SAME(10) pattern length %d: %v", n, err)
	}
	r, err = d.Execute(short, pattern)
	if err != nil || r.Status != 0 {
		t.Fatal("10-byte repeat", err)
	}
	for _, lba := range []int64{2, 3, 4} {
		media.ReadAt(got, lba*512)
		if !bytes.Equal(got, pattern) {
			t.Fatal("10-byte repeat missing", lba)
		}
	}
	media.ReadAt(got, 5*512)
	if !bytes.Equal(got, make([]byte, 512)) {
		t.Fatal("10-byte repeat exceeded range")
	}
}

func TestDiskModeSelectSavedAndAtomic(t *testing.T) {
	base, err := block.NewZeroDevice(1<<20, 512)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDisk(base, DiskIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	sense := []byte{0x1a, 8, 1, 0, 64, 0}
	page, err := d.Execute(sense, nil)
	if err != nil {
		t.Fatal(err)
	}
	parameters := bytes.Clone(page.Data)
	parameters[0], parameters[2], parameters[6] = 0, 0, 0xc4
	selectCDB := []byte{0x15, 0x11, 0, 0, byte(len(parameters)), 0}
	r, err := d.Execute(selectCDB, parameters)
	if err != nil || r.Status != 0 {
		t.Fatalf("select: %+v %v", r, err)
	}
	parameters[6] = 0
	parameters = append(parameters, 0x14, 1, 0)
	selectCDB[4] = byte(len(parameters))
	r, err = d.Execute(selectCDB, parameters)
	if err != nil || r.Status != 2 {
		t.Fatalf("invalid trailing page: %+v %v", r, err)
	}
	for pc, want := range []byte{0xc4, 0xc4, 0, 0xc4} {
		sense[2] = byte(pc)<<6 | 1
		r, err = d.Execute(sense, nil)
		if err != nil || r.Status != 0 || r.Data[6] != want {
			t.Fatalf("page control %d: %+v %v", pc, r, err)
		}
	}
}

func TestDiskSkipReadWritePreservesHoles(t *testing.T) {
	base, _ := block.NewZeroDevice(1<<20, 512)
	overlay, _ := blockstar.NewOverlayDevice(base, 1<<20, 4096)
	disk, err := NewDisk(overlay, DiskIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	// Real 571A mask: first 64 sectors, then 32 at offsets 224..255.
	cdb := []byte{0xea, 0, 0, 0, 0, 9, 32, 0, 96, 0}
	mask := make([]byte, 32)
	copy(mask, bytes.Repeat([]byte{0xff}, 8))
	copy(mask[28:], []byte{0xff, 0xff, 0xff, 0xff})
	data := append(bytes.Repeat([]byte{0x51}, 64*512), bytes.Repeat([]byte{0x92}, 32*512)...)
	before := bytes.Repeat([]byte{0x37}, 256*512)
	if _, err := overlay.WriteAt(before, 9*512); err != nil {
		t.Fatal(err)
	}
	write, err := disk.PrepareSkip(0, cdb, mask, data)
	if err != nil || write.Result().Status != 0 {
		t.Fatalf("prepare masked write: %v", err)
	}
	if err := write.Complete(); err != nil {
		t.Fatal(err)
	}
	actual := make([]byte, len(before))
	if _, err := overlay.ReadAt(actual, 9*512); err != nil {
		t.Fatal(err)
	}
	copy(before, data[:64*512])
	copy(before[224*512:], data[64*512:])
	if !bytes.Equal(actual, before) {
		t.Fatal("masked write misplaced sectors or touched skipped LBAs")
	}
	cdb[0] = 0xe8
	read, err := disk.PrepareSkip(0, cdb, mask, nil)
	if err != nil || !bytes.Equal(read.Result().Data, data) {
		t.Fatalf("masked read: %v", err)
	}
	mask[10] = 1
	bad, err := disk.PrepareSkip(0, cdb, mask, nil)
	if err != nil || bad.Result().Status == 0 {
		t.Fatalf("bad mask population: %v", err)
	}
}

func TestDiskLogSenseSupportedPagesOnly(t *testing.T) {
	base, err := block.NewZeroDevice(1<<20, 512)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDisk(base, DiskIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := d.Execute([]byte{0x4d, 0, 0x40, 0, 0, 0, 0, 0, 0xff, 0}, nil)
	if err != nil || r.Status != 0 || !bytes.Equal(r.Data, []byte{0, 0, 0, 1, 0}) {
		t.Fatalf("supported pages: %+v %v", r, err)
	}
	r, err = d.Execute([]byte{0x4d, 0, 0x40, 0, 0, 0, 0, 0, 3, 0}, nil)
	if err != nil || !bytes.Equal(r.Data, []byte{0, 0, 0}) {
		t.Fatalf("allocation length: %+v %v", r, err)
	}
	// RS540-G LIC requests cumulative vendor page 30 from its 4327 disk.
	for _, cdb := range [][]byte{
		{0x4d, 0, 0x70, 0, 0, 0, 0, 0, 0xff, 0},
		{0x4d, 1, 0x40, 0, 0, 0, 0, 0, 0xff, 0},
	} {
		r, err = d.Execute(cdb, nil)
		if err != nil || r.Status != 2 || r.Sense[2] != 5 || r.Sense[12] != 0x24 {
			t.Fatalf("%x: %+v %v", cdb, r, err)
		}
		r, err = d.Execute([]byte{3, 0, 0, 0, 18, 0}, nil)
		if err != nil || r.Data[2] != 5 || r.Data[12] != 0x24 {
			t.Fatalf("request sense after %x: %+v %v", cdb, r, err)
		}
	}
}
