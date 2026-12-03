package sun386i

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/scsi"
)

func TestWD33C93SelectAndTransfer(t *testing.T) {
	payload := make([]byte, 1024)
	for i := range payload[512:] {
		payload[512+i] = byte(i)
	}
	media, err := block.NewFileDevice(bytes.NewReader(payload), block.FileDeviceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	target, err := scsi.NewDisk(media, scsi.DiskIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	m := &Machine{target: target}
	d := &m.scsi
	write := func(reg byte, data ...byte) {
		t.Helper()
		d.Port(m, false, reg, true)
		for _, v := range data {
			d.Port(m, true, v, true)
		}
	}
	read := func(reg byte) byte {
		t.Helper()
		d.Port(m, false, reg, true)
		return byte(d.Port(m, true, 0, false))
	}
	write(0, 15)
	write(0x18, 0)
	if read(0x17) != 1 || d.Port(m, false, 0, false) != 0 {
		t.Fatal("reset status or interrupt acknowledge")
	}
	write(3, 8, 0, 0, 1, 1, 0) // READ(6), LBA 1
	write(0x12, 0, 2, 0, 0)    // 512 bytes, target 0
	write(0x18, 9)
	if d.Port(m, false, 0, false) != 0x21 {
		t.Fatal("data not ready")
	}
	write(0x19)
	for i, v := range payload[512:] {
		if got := byte(d.Port(m, true, 0, false)); got != v {
			t.Fatalf("byte %d: %#x", i, got)
		}
	}
	if d.TransferCount() != 0 || d.Port(m, false, 0, false) != 0x80 || read(0x17) != 0x16 || read(0xf) != 0 {
		t.Fatal("completion status or transfer residue")
	}
	write(0x15, 3)
	write(0x18, 9)
	if read(0x17) != 0x42 {
		t.Fatal("missing target did not time out")
	}
}

func TestSCSIDMAUsesProgrammedBufferAndCount(t *testing.T) {
	m := &Machine{ram: make([]byte, 4096)}
	m.scsi.Registers[1] = 0x80
	m.dma[1].mode[3] = 0x47
	m.dmaChannels[7] = channelDMA{target: 0x100, requester: scsiBase, count: 3}
	if !m.SCSIDMAEnabled(true) || !m.SCSITransfer([]byte("xy"), true) ||
		m.dmaChannels[7].count != 1 || m.dma[1].terminal != 0 {
		t.Fatal("partial SCSI DMA did not retain residue")
	}
	if !m.SCSITransfer([]byte("ab"), true) || string(m.ram[0x100:0x104]) != "xyab" ||
		m.dma[1].terminal != 8 || m.dma[1].mask != 8 || m.dmaChannels[7].count != 0xffffff {
		t.Fatal("SCSI DMA did not reach terminal count")
	}
}

func TestChainedSCSIReadAcrossNoncontiguousPages(t *testing.T) {
	data := make([]byte, 8192)
	for i := range data {
		data[i] = byte((i/4096)*77 + i)
	}
	media, err := block.NewFileDevice(bytes.NewReader(data), block.FileDeviceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	disk, err := scsi.NewDisk(media, scsi.DiskIdentity{})
	if err != nil {
		t.Fatal(err)
	}
	m := &Machine{ram: make([]byte, 16384), target: disk}
	b := &m.dma[1]
	b.mode[3] = 0x47
	m.dmaChannels[7] = channelDMA{count: 4095, target: 8192, requester: scsiBase}
	m.dmaBase[7] = m.dmaChannels[7]
	b.write(0x19, 7)
	wd := &m.scsi
	wd.Registers[0] = 7
	wd.Port(m, false, 0x18, true)
	wd.Port(m, true, 0, true)
	wd.Port(m, false, 0x17, true)
	wd.Port(m, true, 0, false)
	wd.Registers[1] = 0x80
	wd.Registers[3] = 8
	wd.Registers[7] = 16
	wd.Registers[19] = 32
	wd.Port(m, false, 0x18, true)
	wd.Port(m, true, 8, true)
	if !wd.DMAPending() || wd.IRQ || wd.TransferCount() != 4096 || !bytes.Equal(m.ram[8192:12288], data[:4096]) {
		t.Fatal("partial DMA must wait for second descriptor")
	}
	// The CPU supplies the next 4 KiB descriptor in response to IRQ1.
	write := func(port, v byte) {
		t.Helper()
		if !m.dmaAccess(port, &v, true) {
			t.Fatalf("unmapped DMA register %x", port)
		}
	}
	write(0x0c, 0)
	write(0xc6, 0)
	write(0xc6, 0)
	write(0x8a, 0)
	write(0xd6, 0)
	b.write(0x19, 3)
	wd.DMA(m)
	if wd.DMAPending() || !wd.IRQ || wd.Registers[23] != 0x16 || wd.TransferCount() != 0 || !bytes.Equal(m.ram[:4096], data[4096:]) {
		t.Fatal("chained read did not finish at second physical page", wd.Registers)
	}
}
