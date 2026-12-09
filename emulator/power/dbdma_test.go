package power

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"testing"
)

func TestPaddingtonSerialDMAWaitsForReceiveCharacters(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20})
	p := newPaddington()
	c := m.CPUs[0]
	const list, destination, channel = 0x100, 0x200, 5
	words := binary.LittleEndian
	words.PutUint16(m.Mem[list:], 2)
	words.PutUint16(m.Mem[list+2:], 0x2030) // INPUT_MORE, interrupt on completion.
	words.PutUint32(m.Mem[list+4:], destination)
	m.Mem[destination], m.Mem[destination+1] = 0xff, 0xff
	d := &p.dma[channel]
	d.registers[1], d.registers[3] = dbdmaRun|dbdmaActive, list
	p.irq[1].mask = 1 << channel
	poll := func() {
		t.Helper()
		if err := p.poll(c); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	if d.registers[3] != list || m.Mem[destination] != 0xff || c.external {
		t.Fatal("idle SCC must leave the DMA descriptor pending")
	}
	p.scc.SetConnected()
	for _, value := range []byte{3, 1, 1, 0xe0} {
		if err := p.scc.Access(4, []byte{value}, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	p.scc.Receive([]byte{'A'})
	poll()
	if d.registers[3] != list || m.Mem[destination] != 'A' || m.Mem[destination+1] != 0xff || c.external {
		t.Fatal("partial SCC input completed the descriptor prematurely")
	}
	p.scc.Receive([]byte{'B'})
	poll()
	if d.registers[3] != list+16 || string(m.Mem[destination:destination+2]) != "AB" || !c.external {
		t.Fatal("SCC input did not finish the descriptor and interrupt")
	}
}

func TestPaddingtonSerialDMATransmitsToConsoleChannel(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20})
	p := newPaddington()
	c := m.CPUs[0]
	console, err := p.serialConsole()
	if err != nil {
		t.Fatal(err)
	}
	defer console.Close()
	const list, source, channel = 0x100, 0x200, 4
	words := binary.LittleEndian
	words.PutUint16(m.Mem[list:], 3)
	words.PutUint16(m.Mem[list+2:], 0x1030) // OUTPUT_LAST, interrupt on completion.
	words.PutUint32(m.Mem[list+4:], source)
	copy(m.Mem[source:], "AT\r")
	d := &p.dma[channel]
	d.registers[1], d.registers[3] = dbdmaRun|dbdmaActive, list
	p.irq[1].mask = 1 << channel
	if err := p.poll(c); err != nil || d.registers[3] != list || console.HasInput() || c.external {
		t.Fatalf("unconfigured transmitter accepted DMA: %v", err)
	}
	for _, value := range []byte{5, 0x68, 1, 0xe0, 0x0e, 4} {
		if err := p.scc.Access(4, []byte{value}, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := p.poll(c); err != nil {
			t.Fatal(err)
		}
	}
	var data [3]byte
	if n, err := console.ReadAvailable(data[:]); n != 3 || err != nil || string(data[:]) != "AT\r" || d.registers[3] != list+16 || !c.external {
		t.Fatalf("serial DMA output %q, size %d, err %v, pointer %#x, interrupt %v", data, n, err, d.registers[3], c.external)
	}
}

func TestDBDMASilentAudioCaptureCompletesAtFrameRate(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20})
	var sound burgundy
	const list, destination, count = 0x100, 0x200, 1764
	d := dbdmaChannel{}
	d.registers[1] = dbdmaRun | dbdmaActive
	d.registers[3] = list
	binary.LittleEndian.PutUint16(m.Mem[list:], count)
	binary.LittleEndian.PutUint16(m.Mem[list+2:], 0x3030) // INPUT_LAST with interrupt.
	binary.LittleEndian.PutUint32(m.Mem[list+4:], destination)
	copy(m.Mem[destination:], bytes.Repeat([]byte{0xff}, count+1))
	for _, now := range []uint64{1, 10000} {
		irq, err := d.poll(m, &sound, dbdmaSerial{}, now)
		if err != nil || irq || m.Mem[destination] != 0xff {
			t.Fatalf("capture completed early at %d µs: irq=%v, err=%v", now, irq, err)
		}
	}
	irq, err := d.poll(m, &sound, dbdmaSerial{}, 10001)
	if err != nil || !irq || d.registers[3] != list+16 || m.Mem[destination+count] != 0xff ||
		!bytes.Equal(m.Mem[destination:destination+count], make([]byte, count)) {
		t.Fatalf("capture result: irq=%v, err=%v, descriptor=%#x", irq, err, d.registers[3])
	}
}

func TestDBDMAControllerCommandsWithoutStream(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20})
	const list, data = 0x100, 0x200
	words := binary.LittleEndian
	words.PutUint16(m.Mem[list+2:], 0x5000)
	words.PutUint32(m.Mem[list+4:], data)
	d := dbdmaChannel{}
	write := func(offset uint64, value uint32) {
		t.Helper()
		if _, err := d.access(offset, true, uint64(bits.ReverseBytes32(value))); err != nil {
			t.Fatal(err)
		}
	}
	step := func() bool {
		t.Helper()
		interrupt, err := d.poll(m, nil, dbdmaSerial{}, 1)
		if err != nil {
			t.Fatal(err)
		}
		return interrupt
	}
	write(12, list)
	write(0, dbdmaRun<<16|dbdmaRun)
	if step() || d.registers[1] != dbdmaRun|dbdmaDead || d.registers[3] != list {
		t.Fatalf("DBDMA invalid stream key state: %#v", d.registers)
	}
	write(0, dbdmaRun<<16)
	words.PutUint16(m.Mem[list:], 3) // A two-byte transfer with the low bit ignored.
	words.PutUint16(m.Mem[list+2:], 0x4600)
	words.PutUint32(m.Mem[list+4:], data+1)
	words.PutUint32(m.Mem[list+8:], 0x93d48765)
	words.PutUint16(m.Mem[list+16:], 2)
	words.PutUint16(m.Mem[list+18:], 0x5630) // LOAD_QUAD with an interrupt.
	words.PutUint32(m.Mem[list+20:], data)
	words.PutUint16(m.Mem[list+34:], 0x7000)
	write(0, dbdmaRun<<16|dbdmaRun)
	if step() || words.Uint32(m.Mem[data:]) != 0x8765 {
		t.Fatalf("DBDMA STORE_QUAD wrote %#x", words.Uint32(m.Mem[data:]))
	}
	if !step() || words.Uint32(m.Mem[list+24:]) != 0x8765 {
		t.Fatalf("DBDMA LOAD_QUAD returned %#x", words.Uint32(m.Mem[list+24:]))
	}
	if step() || d.registers[1] != dbdmaRun || d.registers[3] != list+32 {
		t.Fatalf("DBDMA STOP state: %#v", d.registers)
	}
}

func TestDBDMAAudioCommandsUseSystemMappedRegisters(t *testing.T) {
	m := NewMachine(Config{Memory: 1 << 20, PVR: 0x00080202})
	if err := m.AttachGrackle(); err != nil {
		t.Fatal(err)
	}
	p := newPaddington()
	m.grackle.paddington = p
	const ioBase, list = 0x80800000, 0x100
	words := binary.LittleEndian
	words.PutUint32(p.pci[0x10:], ioBase)
	p.pci[4] = 2
	const audioIRQ = 1 << 8
	p.irq[1].mask = paddingtonIRQEmulation | audioIRQ
	d := &p.dma[8]
	d.registers[1], d.registers[3] = dbdmaRun|dbdmaActive, list

	words.PutUint16(m.Mem[list:], 4)
	words.PutUint16(m.Mem[list+2:], 0x4600) // STORE_QUAD to the byte swap control.
	words.PutUint32(m.Mem[list+4:], ioBase+0x14040)
	words.PutUint32(m.Mem[list+8:], 1)
	words.PutUint16(m.Mem[list+16:], 4)
	words.PutUint16(m.Mem[list+18:], 0x5630) // LOAD_QUAD from the sample counter, with IRQ.
	words.PutUint32(m.Mem[list+20:], ioBase+0x14050)
	m.tbOffset = 10_000 * 512
	c := m.CPUs[0]
	if err := p.poll(c); err != nil {
		t.Fatal(err)
	}
	if p.sound.byteswap != 1 || d.registers[3] != list+16 {
		t.Fatalf("STORE_QUAD left byte swap %#x and command pointer %#x", p.sound.byteswap, d.registers[3])
	}
	if err := p.poll(c); err != nil {
		t.Fatal(err)
	}
	if count := words.Uint32(m.Mem[list+24:]); count != 441 || d.registers[3] != list+32 || !c.external {
		t.Fatalf("LOAD_QUAD returned %d samples, command pointer %#x, and external interrupt %v", count, d.registers[3], c.external)
	}
	ack := func(bitsToClear uint32) {
		t.Helper()
		if _, ok := p.access(c, ioBase+0x28, 4, true, uint64(bits.ReverseBytes32(bitsToClear))); !ok {
			t.Fatal("Paddington rejected the interrupt acknowledgement")
		}
	}
	ack(paddingtonIRQEmulation)
	if irq := p.irq[1]; irq.events != 0 || irq.levels != audioIRQ || c.external {
		t.Fatalf("global event clear hid the live audio completion: %#v, external=%v", irq, c.external)
	}
	ack(audioIRQ)
	if irq := p.irq[1]; irq.events != audioIRQ || irq.levels != 0 || !c.external {
		t.Fatalf("channel acknowledgement did not latch the falling transition: %#v, external=%v", irq, c.external)
	}
}
