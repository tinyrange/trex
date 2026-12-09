package power

import (
	"bytes"
	"testing"

	"github.com/tinyrange/trex/emulator/via6522"
)

func TestCUDAMicrocontrollerAndParameterRAM(t *testing.T) {
	d := newCUDA()
	call := func(command, want []byte) {
		t.Helper()
		d.commandLen = copy(d.command[:], command)
		if err := d.respond(0); err != nil || !bytes.Equal(d.response[:d.responseLen], want) {
			t.Fatalf("CUDA %x response %x, %v; want %x", command, d.response[:d.responseLen], err, want)
		}
	}
	call([]byte{1, 8, 0, 0xa1, 0x12}, []byte{1, 0, 8})
	if got := d.readMemory(0x00a1); got != 0x12 {
		t.Fatalf("CUDA RAM at 0x00a1 = %#x, want 0x12", got)
	}
	call([]byte{1, 12, 0, 0xa1, 0x34}, []byte{1, 0, 12})
	call([]byte{1, 7, 0, 0xa1}, []byte{1, 0, 7, 0x34})
	if got := d.readMemory(0x01a1); got != 0x34 {
		t.Fatalf("CUDA memory at 0x01a1 = %#x, want PRAM value 0x34", got)
	}
}

func TestCUDACombinedReadUsesSelectedDIMM(t *testing.T) {
	d := newCUDA()
	var err error
	d.spd, err = imacSDRAM(64 << 20)
	if err != nil {
		t.Fatal(err)
	}
	testCUDAExchange(t, &d, []byte{1, 0x25, 0xa0, 0, 0xa1}, []byte{1, 0, 0x25, 128, 8, 4, 12, 9, 1}, true)
}

func TestCUDAReadsSuccessiveROMAddresses(t *testing.T) {
	d := newCUDA()
	d.firmware = make([]byte, cudaROMSize)
	copy(d.firmware, []byte{0x29, 0x14, 0xf5})
	d.writeMemory(cudaROMBase, 0)
	testCUDAExchange(t, &d, []byte{1, 2, 0x0b, 0}, []byte{1, 0, 2, 0x29, 0x14, 0xf5}, true)
}

func TestCUDASimpleI2C(t *testing.T) {
	d := newCUDA()
	var err error
	d.spd, err = imacSDRAM(64 << 20)
	if err != nil {
		t.Fatal(err)
	}
	d.commandLen = copy(d.command[:], []byte{1, 0x22, 0x41})
	if err := d.respond(0); err != nil || !bytes.Equal(d.response[:d.responseLen], []byte{2, 5, 1, 0x22}) {
		t.Fatalf("CUDA I²C probe of an empty address = %x, %v", d.response[:d.responseLen], err)
	}
	d.commandLen = copy(d.command[:], []byte{1, 0x22, 0xa0, 0x02})
	if err := d.respond(0); err != nil || !bytes.Equal(d.response[:d.responseLen], []byte{1, 0, 0x22}) {
		t.Fatalf("CUDA I²C address write = %x, %v", d.response[:d.responseLen], err)
	}
	testCUDAExchange(t, &d, []byte{1, 0x22, 0xa1}, []byte{1, 0, 0x22, d.spd[0][2], d.spd[0][3]}, true)
	monitorCommand := make([]byte, 259)
	copy(monitorCommand, []byte{1, 0x22, 0x6e})
	testCUDAExchange(t, &d, monitorCommand, []byte{2, 5, 1, 0x22}, false)
}

func TestCUDAOneSecondClockMode(t *testing.T) {
	d := newCUDA()
	d.commandLen = copy(d.command[:], []byte{1, 0x1b, 3})
	if err := d.respond(0); err != nil {
		t.Fatal(err)
	}
	finish := func() {
		d.responseIndex, d.request = d.responseLen, false
		d.via.Read(10, 0xff, 0xff)
	}
	reply := func(second uint64, want []byte) {
		t.Helper()
		d.advanceClock(second)
		if !d.request || d.via.Read(13, 0xff, 0xff)&via6522.Shift == 0 || !bytes.Equal(d.response[:d.responseLen], want) {
			t.Fatalf("CUDA clock at second %d: %x, want %x and a shift interrupt", second, d.response[:d.responseLen], want)
		}
	}
	finish()
	reply(1, []byte{1, 0, 3, 0xb2, 0xb1, 0xc0, 0x81})
	finish()
	reply(2, []byte{3})
	d.advanceClock(3) // Keep the previous notification awaiting the host.
	if d.responseLen != 1 || d.response[0] != 3 {
		t.Fatal("CUDA clock overwrote a pending packet")
	}
	finish()
	reply(4, []byte{1, 0, 3, 0xb2, 0xb1, 0xc0, 0x84})
}

func TestCUDAADBDeviceList(t *testing.T) {
	d := newCUDA()
	testCUDAExchange(t, &d, []byte{1, 0x19, 0x21, 0x0c}, []byte{1, 0, 0x19}, false)
	testCUDAExchange(t, &d, []byte{1, 0x1a}, []byte{1, 0, 0x1a, 0x21, 0x0c}, false)
}

func TestCUDAFileServerModeUpdatesControllerFlags(t *testing.T) {
	d := newCUDA()
	d.writeMemory(cudaServerFlags, 0x81)
	testCUDAExchange(t, &d, []byte{1, 0x13, 1}, []byte{1, 0, 0x13}, false)
	testCUDAExchange(t, &d, []byte{1, 2, 0, cudaServerFlags}, []byte{1, 0, 2, 0x85}, true)
	testCUDAExchange(t, &d, []byte{1, 0x13, 0}, []byte{1, 0, 0x13}, false)
	if got := d.readMemory(cudaServerFlags); got != 0x81 {
		t.Fatalf("file-server mode touched other flags: %#x", got)
	}
}

func TestCUDAAutoPollPeriod(t *testing.T) {
	d := newCUDA()
	testCUDAExchange(t, &d, []byte{1, 0x16}, []byte{1, 0, 0x16, 11}, false)
	testCUDAExchange(t, &d, []byte{1, 0x14, 12}, []byte{1, 0, 0x14}, false)
	testCUDAExchange(t, &d, []byte{1, 0x16}, []byte{1, 0, 0x16, 12}, false)
}

func TestCUDATimerTickleReloadAndExpiration(t *testing.T) {
	d := newCUDA()
	d.writeMemory(cudaPowerFlags, 0x05)
	testCUDAExchange(t, &d, []byte{1, 0x24, 2}, []byte{1, 0, 0x24}, false)
	d.advance(cudaRTIPeriod)
	if count := d.readMemory(cudaTickleCount); count != 1 || d.readMemory(cudaPowerFlags) != 0x05 {
		t.Fatalf("after one timer interrupt, countdown = %d, flags = %#x", count, d.readMemory(cudaPowerFlags))
	}
	testCUDAExchange(t, &d, []byte{1, 0x24, 3}, []byte{1, 0, 0x24}, false)
	d.advance(4*cudaRTIPeriod - 1)
	if count := d.readMemory(cudaTickleCount); count != 1 || d.readMemory(cudaPowerFlags) != 0x05 {
		t.Fatalf("reloaded countdown = %d, flags = %#x", count, d.readMemory(cudaPowerFlags))
	}
	d.advance(4 * cudaRTIPeriod)
	if count := d.readMemory(cudaTickleCount); count != 0 || d.readMemory(cudaPowerFlags) != 0x04 {
		t.Fatalf("expired countdown = %d, flags = %#x", count, d.readMemory(cudaPowerFlags))
	}
}

func testCUDAExchange(t *testing.T, d *cuda, command, response []byte, streaming bool) {
	t.Helper()
	write := func(now uint64, reg, data byte) {
		t.Helper()
		if _, err := d.access(now, reg, true, data); err != nil {
			t.Fatal(err)
		}
	}
	read := func(now uint64, reg byte) byte {
		t.Helper()
		value, err := d.access(now, reg, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	now := d.ticks*100000/78336 + 100
	write(now, 0, cudaHandshake)
	write(now, 2, cudaHandshake)
	write(now, 11, 0x1c) // External shift in output mode.
	line := byte(cudaHandshake)
	for i, b := range command {
		write(now, 10, b)
		if i == 0 {
			line &^= cudaTransfer
		} else {
			line ^= cudaAcknowledge
		}
		write(now, 0, line)
		now += 20
		if read(now, 13)&via6522.Shift == 0 {
			t.Fatal("missing shift completion while sending")
		}
		read(now, 10)
	}
	write(now, 11, 0x0c)
	write(now, 0, cudaHandshake)
	if read(now, 0)&cudaRequest == 0 {
		t.Fatal("CUDA announced a reply before completing the outbound transfer")
	}
	now += 20
	if read(now, 13)&via6522.Shift == 0 || read(now, 0)&cudaRequest != 0 {
		t.Fatal("CUDA completion interrupt did not announce the pending reply")
	}
	read(now, 10)
	line = cudaHandshake
	for i, want := range response {
		if i == 0 {
			line &^= cudaTransfer
		} else {
			line ^= cudaAcknowledge
		}
		write(now, 0, line)
		now += 20
		if value := read(now, 10); value != want {
			t.Fatalf("reply byte %d = %#x, want %#x", i, value, want)
		}
		pending := read(now, 0)&cudaRequest == 0
		if pending != (i+1 < len(response) || streaming) {
			t.Fatalf("CUDA request after reply byte %d = %v", i, pending)
		}
	}
	write(now, 0, cudaHandshake)
	if d.hasResponse() {
		t.Fatal("CUDA read continued after the host ended the transfer")
	}
}
