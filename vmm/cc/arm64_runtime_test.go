package cc

import (
	"context"
	"encoding/binary"
	"image/color"
	"testing"

	"github.com/tinyrange/trex/channel"
	"go.starlark.net/starlark"
)

type permissionCPU struct{ arm64ChannelCPU }

func (*permissionCPU) ProtectRAM(uint64, uint64, bool, bool, bool) error { return nil }

func (*permissionCPU) Counter() (uint64, uint64, error) { return 0, 24000000, nil }

func TestARM64GoldfishCaptureOwnsGuestPixels(t *testing.T) {
	const ram = 0x40000000
	const base = 0x09010000
	d := &arm64Driver{
		cpu: &permissionCPU{}, ctx: context.Background(), base: ram,
		ram: []byte{0x00, 0xf8, 0xe0, 0x07}, // Red and green RGB565.
	}
	fb := newARM64GoldfishFramebuffer(d, base, 34, 2, 1)
	if err := fb.Write(base+0x10, 4, ram); err != nil {
		t.Fatal(err)
	}
	frame, err := fb.CaptureFrame()
	if err != nil || frame == nil {
		t.Fatalf("capture: %v, %v", frame, err)
	}
	clear(d.ram)
	if first, second := frame.RGBAAt(0, 0), frame.RGBAAt(1, 0); first != (color.RGBA{R: 255, A: 255}) || second != (color.RGBA{G: 255, A: 255}) {
		t.Fatalf("captured colors = %v, %v", first, second)
	}
}

func TestARM64RuntimeDMAHonorsProtectionAndPermissionUpdates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &arm64Driver{cpu: &permissionCPU{}, ctx: ctx, base: 0x10000, ram: make([]byte, 0x10000), permissions: []arm64Permission{{address: 0x10000, size: 0x10000, read: true, write: true, execute: true}}}
	if err := d.Protect(0x14000, 0x4000, true, false, true); err != nil {
		t.Fatal(err)
	}
	for _, a := range []uint64{0x14000, 0x17fff} {
		if _, err := d.Memory(a, 1, true); err == nil {
			t.Fatal("protected DMA accepted")
		}
	}
	if _, err := d.Memory(0x13fff, 2, true); err == nil {
		t.Fatal("cross-boundary DMA accepted")
	}
	if _, err := d.Memory(0x14000, 4, false); err != nil {
		t.Fatal(err)
	}
	if err := d.Protect(0x15000, 0x1000, true, true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Memory(0x15000, 0x1000, true); err != nil {
		t.Fatal("permission update ignored", err)
	}
	if _, err := d.Memory(0x14fff, 2, true); err == nil {
		t.Fatal("partial protection lost")
	}
	cancel()
	if _, err := d.Memory(0x10000, 1, false); err == nil {
		t.Fatal("stale runtime access")
	}
}

type virtioGPUInterruptCPU struct {
	arm64ChannelCPU
	spi   uint32
	level bool
}

func (c *virtioGPUInterruptCPU) SetSPI(spi uint32, level bool) error {
	c.spi, c.level = spi, level
	return nil
}

func TestARM64VirtioGPUDisplayInfo(t *testing.T) {
	const base, spi = 0xa020000, 52
	const ramBase = 0x40000000
	cpu := &virtioGPUInterruptCPU{}
	d := &arm64Driver{cpu: cpu, ctx: context.Background(), base: ramBase, ram: make([]byte, 0x4000)}
	options := starlark.NewDict(4)
	for name, value := range map[string]int{"address": base, "irq": spi, "width": 480, "height": 800} {
		if err := options.SetKey(starlark.String(name), starlark.MakeInt(value)); err != nil {
			t.Fatal(err)
		}
	}
	dev, err := makeARM64Device(d, nil, "virtio-mmio-gpu", options)
	if err != nil {
		t.Fatal(err)
	}
	gpu := dev.(*arm64VirtioGPU)
	t.Cleanup(func() { _ = gpu.Close() })
	if id, err := gpu.Read(base+8, 4); id != 16 || err != nil {
		t.Fatalf("virtio GPU device ID = %d, %v", id, err)
	}
	write := func(offset, value uint64) {
		t.Helper()
		if err := gpu.Write(base+offset, 4, value); err != nil {
			t.Fatal(err)
		}
	}
	le := binary.LittleEndian
	command := d.ram[0x1000:]
	response := d.ram[0x2000:]
	le.PutUint32(command, 0x0100) // GET_DISPLAY_INFO
	le.PutUint64(d.ram[0x100:], ramBase+0x1000)
	le.PutUint32(d.ram[0x108:], 24)
	le.PutUint16(d.ram[0x10c:], 1) // NEXT
	le.PutUint16(d.ram[0x10e:], 1)
	le.PutUint64(d.ram[0x110:], ramBase+0x2000)
	le.PutUint32(d.ram[0x118:], 408)
	le.PutUint16(d.ram[0x11c:], 2) // WRITE
	le.PutUint16(d.ram[0x202:], 1)
	write(0x70, 3) // ACKNOWLEDGE | DRIVER
	write(0x24, 1)
	write(0x20, 1) // VIRTIO_F_VERSION_1
	write(0x70, 11)
	write(0x38, 8)
	write(0x80, ramBase+0x100)
	write(0x90, ramBase+0x200)
	write(0xa0, ramBase+0x300)
	write(0x44, 1)
	write(0x70, 15)
	write(0x50, 0)
	if le.Uint32(response) != 0x1101 || le.Uint32(response[32:]) != 480 || le.Uint32(response[36:]) != 800 {
		t.Fatalf("unexpected display information: %x", response[:40])
	}
	if !cpu.level || cpu.spi != spi || le.Uint16(d.ram[0x302:]) != 1 {
		t.Fatalf("control queue did not complete on SPI %d", spi)
	}
	write(0x64, 1)
	if cpu.level {
		t.Fatal("interrupt acknowledgement did not clear the SPI")
	}
}

func TestVirtioMMIOConsoleCompletesBothQueues(t *testing.T) {
	host, guest, err := channel.NewMemoryPair(4)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	defer guest.Close()
	const base = 0xa000000
	const ramBase = 0x40000000
	d := &arm64Driver{ctx: context.Background(), base: ramBase, ram: make([]byte, 4096)}
	var irq bool
	dev := newVirtioMMIOConsole(base, guest, d.Memory, func(level bool) error {
		irq = level
		return nil
	})
	write := func(offset, value uint64) {
		t.Helper()
		if err := dev.Write(base+offset, 4, value); err != nil {
			t.Fatal(err)
		}
	}
	write(0x70, 3)
	write(0x24, 1)
	write(0x20, 1)
	write(0x70, 11)
	le := binary.LittleEndian
	for i, queue := range []struct {
		descriptor, available, used, data uint64
		length                            uint32
		flags                             uint16
	}{
		{0x100, 0x200, 0x300, 0x400, 8, 2},
		{0x500, 0x600, 0x700, 0x800, 6, 0},
	} {
		write(0x30, uint64(i))
		write(0x38, 8)
		write(0x80, ramBase+queue.descriptor)
		write(0x90, ramBase+queue.available)
		write(0xa0, ramBase+queue.used)
		write(0x44, 1)
		le.PutUint64(d.ram[queue.descriptor:], ramBase+queue.data)
		le.PutUint32(d.ram[queue.descriptor+8:], queue.length)
		le.PutUint16(d.ram[queue.descriptor+12:], queue.flags)
		le.PutUint16(d.ram[queue.available+2:], 1)
	}
	write(0x70, 15)
	write(0x50, 0)
	if irq || le.Uint16(d.ram[0x302:]) != 0 {
		t.Fatal("receive completed before host data arrived")
	}
	if _, err := host.Write([]byte("rx")); err != nil {
		t.Fatal(err)
	}
	if err := dev.Poll(); err != nil {
		t.Fatal(err)
	}
	if !irq || le.Uint32(d.ram[0x308:]) != 2 || string(d.ram[0x400:0x402]) != "rx" {
		t.Fatal("receive did not deliver host data")
	}
	write(0x64, 1)
	copy(d.ram[0x800:], "output")
	write(0x50, 1)
	if irq || le.Uint16(d.ram[0x702:]) != 0 {
		t.Fatal("transmit completed while the stream was full")
	}
	var buf [6]byte
	if n, err := host.Read(buf[:4]); n != 4 || err != nil {
		t.Fatalf("reading first part: %d, %v", n, err)
	}
	if err := dev.Poll(); err != nil {
		t.Fatal(err)
	}
	if n, err := host.Read(buf[4:]); n != 2 || err != nil {
		t.Fatalf("reading last part: %d, %v", n, err)
	}
	if !irq || le.Uint16(d.ram[0x702:]) != 1 || string(buf[:]) != "output" {
		t.Fatalf("transmit retry: %q", buf)
	}
}

func TestARM64VirtioRNGCompletesEntropyQueue(t *testing.T) {
	const base, spi, ramBase = 0xa000600, 52, 0x40000000
	cpu := &virtioGPUInterruptCPU{}
	driver := &arm64Driver{cpu: cpu, ctx: context.Background(), base: ramBase, ram: make([]byte, 0x2000)}
	options := starlark.NewDict(2)
	for name, value := range map[string]int{"address": base, "irq": spi} {
		if err := options.SetKey(starlark.String(name), starlark.MakeInt(value)); err != nil {
			t.Fatal(err)
		}
	}
	device, err := makeARM64Device(driver, nil, "virtio-mmio-rng", options)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := device.Read(base+8, 4); id != 4 || err != nil {
		t.Fatalf("virtio RNG ID = %d, %v", id, err)
	}
	write := func(reg, value uint64) {
		t.Helper()
		if err := device.Write(base+reg, 4, value); err != nil {
			t.Fatal(err)
		}
	}
	le := binary.LittleEndian
	le.PutUint64(driver.ram[0x100:], ramBase+0x1000)
	le.PutUint32(driver.ram[0x108:], 32)
	le.PutUint16(driver.ram[0x10c:], 2) // WRITE
	le.PutUint16(driver.ram[0x202:], 1)
	write(0x70, 3)
	write(0x24, 1)
	write(0x20, 1)
	write(0x70, 11)
	write(0x38, 8)
	write(0x80, ramBase+0x100)
	write(0x90, ramBase+0x200)
	write(0xa0, ramBase+0x300)
	write(0x44, 1)
	write(0x70, 15)
	write(0x50, 0)
	if !cpu.level || cpu.spi != spi || le.Uint16(driver.ram[0x302:]) != 1 || le.Uint32(driver.ram[0x308:]) != 32 {
		t.Fatalf("entropy queue did not complete on SPI %d", spi)
	}
	if [32]byte(driver.ram[0x1000:]) == ([32]byte{}) {
		t.Fatal("request did not fill the entropy buffer")
	}
	write(0x64, 1)
	if cpu.level {
		t.Fatal("interrupt acknowledgement did not clear the SPI")
	}
}
