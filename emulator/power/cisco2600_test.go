package power

import (
	"encoding/binary"
	"testing"

	"github.com/tinyrange/trex/vmm/ethernet"
)

func TestCisco2600MonitorAndConsole(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	m.StopAllInterrupts = false
	binary.BigEndian.PutUint32(m.Mem[0x8000:], 0x44000002) // sc
	c := m.CPUs[0]
	for _, test := range []struct{ selector, arg, want uint64 }{
		{7, 0, 0x2b},
		{0x84, 0, 16 << 20},
		{1, 'X', 0},
	} {
		c.PC, c.MSR, c.GPR[3], c.GPR[4] = cisco2600RAMAlias+0x8000, MSRME|MSRRI, test.selector, test.arg
		stop, err := m.Run(3)
		if err != nil || stop.Kind != "budget" || c.PC != cisco2600RAMAlias+0x8004 || c.GPR[3] != test.want {
			t.Fatalf("selector %#x: stop %+v, err %v, pc %#x, r3 %#x", test.selector, stop, err, c.PC, c.GPR[3])
		}
	}
	if got := string(m.cisco2600.console); got != "X" {
		t.Fatalf("monitor console = %q", got)
	}
	if !c.Store(cisco2600UARTBase, 1, 'Y') || string(m.cisco2600.uart[0].TX) != "Y" {
		t.Fatal("UART byte did not reach console")
	}
	if got, ok := c.Load(0x680100f0, 4); !ok || got != 0x18001800 {
		t.Fatalf("PC Card detect = %#x, %v", got, ok)
	}
	c.PC, c.GPR[3] = cisco2600RAMAlias+0x8000, 0xdead
	stop, err := m.Run(3)
	if err != nil || stop.Kind != "monitor-service" || c.GPR[3] != 0xdead {
		t.Fatalf("unsupported selector: stop %+v, err %v", stop, err)
	}
}

func TestMPC860TablewalkAndTLBInvalidation(t *testing.T) {
	m := NewMachine(Config{Memory: 0x10000, PVR: 0x00500202})
	c := m.CPUs[0]
	const address = 0x812342e0
	c.mtspr(mdCTR, 1<<26)
	c.mtspr(mdCTR+3, address&^0xfff|0x200)
	c.mtspr(mdCTR+4, 0x6000)
	c.mtspr(mdCTR+5, 0x7001)
	if v, _ := c.mfspr(mdCTR + 4); v != 0x6810 {
		t.Fatalf("level-one descriptor address = %#x", v)
	}
	if v, _ := c.mfspr(mdCTR + 5); v != 0x78d0 {
		t.Fatalf("level-two descriptor address = %#x", v)
	}
	c.mtspr(mdCTR+6, 0x19f5)
	c.MSR = MSRDR
	if address, err := c.Translate(address, false, accessWrite); address != 0x12e0 || err != nil {
		t.Fatalf("translation = %#x, %v", address, err)
	}
	c.mpc8xxInvalidate(0, true)
	if _, err := c.Translate(address, false, accessRead); err == nil {
		t.Fatal("tlbia retained the old entry")
	}
	if _, ok := c.Load(address, 4); ok || c.PC != 0x1200 || c.DAR != address {
		t.Fatalf("MPC860 DTLB miss PC %#x DAR %#x", c.PC, c.DAR)
	}
}

func TestMPC860SubpageCache(t *testing.T) {
	m := NewMachine(Config{Memory: 0x10000, PVR: 0x00500202})
	c := m.CPUs[0]
	const address = 0x81234000
	c.mtspr(mdCTR+3, address|0x200)
	c.mtspr(mdCTR+5, 1)
	c.mtspr(mdCTR+6, 0x1985) // globally shared page, only the first subpage valid
	c.MSR = MSRDR
	m.Mem[0x1000] = 0x54
	if value, ok := c.Load(address, 1); !ok || value != 0x54 {
		t.Fatalf("first subpage = %#x, %v", value, ok)
	}
	if _, ok := c.Load(address+0x400, 1); ok || c.PC != 0x1200 {
		t.Fatalf("second subpage should miss, PC %#x", c.PC)
	}
}

func TestMPC860WordCarryAndCacheBlock(t *testing.T) {
	for _, jit := range []bool{false, true} {
		m := NewMachine(Config{Memory: 0x10000, PVR: 0x00500202})
		if jit && !m.SetJIT(true) {
			continue
		}
		c := m.CPUs[0]
		c.PC = 0x1000
		c.GPR[4], c.GPR[6] = 0xfd0110df, 0x204f
		for i := 0x2000; i < 0x2080; i++ {
			m.Mem[i] = 0x55
		}
		for i, word := range []uint32{
			0x3d20fd01,                  // lis r9,0xfd01
			0x612910df,                  // ori r9,r9,0x10df
			0x7c804a78,                  // xor r0,r4,r9
			0x21200000,                  // subfic r9,r0,0
			0x7c090114,                  // adde r0,r9,r0
			xForm(0, 0, 6, 1014, false), // dcbz 0,r6
		} {
			binary.BigEndian.PutUint32(m.Mem[0x1000+4*i:], word)
		}
		if _, err := m.Run(6); err != nil {
			t.Fatal(err)
		}
		if uint32(c.GPR[0]) != 1 {
			t.Errorf("jit %t: equal words with different upper bits compared unequal, r0 %#x", jit, c.GPR[0])
		}
		for i := 0x2000; i < 0x2080; i++ {
			want := byte(0x55)
			if i >= 0x2040 && i < 0x2050 {
				want = 0
			}
			if m.Mem[i] != want {
				t.Fatalf("jit %t: dcbz at %#x: got %#x", jit, i, m.Mem[i])
			}
		}
	}
}

func TestCisco2600NVRAMRoundTrip(t *testing.T) {
	newBoard := func() *Machine {
		m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
		if err := m.AttachCisco2600(); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := newBoard()
	if !m.CPUs[0].Store(cisco2600NVRAMBase+0x20, 1, 0x97) {
		t.Fatal("guest NVRAM store failed")
	}
	data, err := m.ReadCisco2600NVRAM()
	if err != nil {
		t.Fatal(err)
	}
	if data[8] != 0x97 {
		t.Fatalf("exported NVRAM: byte 8 %#x", data[8])
	}
	fresh := newBoard()
	if err := fresh.SeedCisco2600NVRAM(data); err != nil {
		t.Fatal(err)
	}
	data[8] = 0
	if value, ok := fresh.CPUs[0].Load(cisco2600NVRAMBase+0x20, 4); !ok || value != 0x97000000 {
		t.Fatalf("cold NVRAM read = %#x, %v", value, ok)
	}
}

func TestMPC860CPMTimerInterrupt(t *testing.T) {
	var timers mpc8xxCPMTimers
	var controller mpc8xxCPIC
	timers.access(0, 0x990, 2, true, 0x1a) // system clock, restart and reference interrupt
	timers.access(0, 0x994, 2, true, 5)
	timers.access(0, 0x980, 2, true, 1)
	controller.access(0x940, 4, true, 0x8080) // level 4, enabled
	controller.access(0x948, 4, true, 1<<0x19)
	timers.poll(63, &controller)
	if controller.siuInput() != 0 {
		t.Fatal("reference interrupt arrived before five ticks")
	}
	timers.poll(64, &controller)
	if input := controller.siuInput(); input != 0x00400000 {
		t.Fatalf("CPM interrupt line = %#x", input)
	}
	vector, _ := controller.access(0x930, 2, true, 1)
	if vector != 0x19<<11 || controller.siuInput() != 0 {
		t.Fatalf("CIVR acknowledgment = %#x, line %#x", vector, controller.siuInput())
	}
	if count, _ := timers.access(64, 0x99c, 2, false, 0); count != 0 {
		t.Fatalf("restart mode counter = %d", count)
	}
}

func TestCisco2600IDMACopyAndCompletion(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	const immr = 0x68010000
	write := func(offset uint64, size int, value uint64) {
		t.Helper()
		if !c.Store(immr+offset, size, value) {
			t.Fatalf("IMMR write at %#x failed", offset)
		}
	}
	read := func(offset uint64, size int, want uint64) {
		t.Helper()
		if value, ok := c.Load(immr+offset, size); !ok || value != want {
			t.Fatalf("IMMR read at %#x = %#x, %v, want %#x", offset, value, ok, want)
		}
	}
	copy(m.Mem[0x1000:], "descriptor DMA")
	const chain = 0x2bc0
	write(0x3cc0, 2, chain)
	write(0x9c0, 2, 0x0511) // INIT IDMA1
	read(0x3ccc, 2, chain)
	write(chain, 4, idmaValid<<16|0x1213)
	write(chain+4, 4, 10)
	write(chain+8, 4, 0x1000)
	write(chain+12, 4, 0x5001)
	write(chain+16, 4, (idmaValid|idmaWrap|idmaLast)<<16|0x1213)
	write(chain+20, 4, 4)
	write(chain+24, 4, 0x100a)
	write(chain+28, 4, 0x500b)
	write(0x14, 4, 0x00400000) // SIU level 4
	write(0x940, 4, 0x8080)    // CPM level 4, enabled
	write(0x948, 4, 1<<21)
	write(0x914, 1, idmaDone)
	write(mpc8xxPCSO, 2, 1)
	if got := string(m.Mem[0x5001:0x500f]); got != "descriptor DMA" {
		t.Fatalf("destination = %q", got)
	}
	read(chain, 2, 0)
	read(chain+16, 2, idmaLast|idmaWrap)
	read(0x3ccc, 2, chain)
	read(0x910, 1, idmaDone)
	if !c.external {
		t.Fatal("IDMA completion did not reach the CPU")
	}
	write(0x930, 2, 1)
	read(0x930, 2, 21<<11)
	write(0x910, 1, idmaDone)
	write(0x94c, 4, 1<<21)
	if c.external {
		t.Fatal("acknowledged IDMA interrupt is still asserted")
	}
}

func TestCisco2621XMLinkCanConnectAfterBoot(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetCisco2621XMMainboard(); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	const lan, config = 0x40000000, 0x68000000
	for _, reg := range []struct{ address, value uint64 }{
		{config + 4, 6}, {config + 0x14, lan}, {lan + 0x10, 0}, // PCI memory and dword I/O
		{lan + 0x14, 33}, {lan + 0x1c, 1}, {lan + 0x14, 34}, // select PHY status
	} {
		if !c.Store(reg.address, 4, reg.value) {
			t.Fatalf("PCI store at %#x failed", reg.address)
		}
	}
	if got, ok := c.Load(lan+0x1c, 4); !ok || got&0x24 != 0 {
		t.Fatalf("unplugged MII status %#x, %t", got, ok)
	}
	binary.BigEndian.PutUint32(m.Mem[0x4000:], 0x60000000) // nop
	c.PC = 0x4000
	if _, err := m.Run(1); err != nil {
		t.Fatal(err)
	}
	port := ethernet.NewSwitch().Connect()
	defer port.Close()
	if err := m.ConnectCisco2600LAN([2]ethernet.Endpoint{port}); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.Load(lan+0x1c, 4); !ok || got&0x24 != 0x24 {
		t.Fatalf("plugged MII status %#x, %t", got, ok)
	}
}

func TestCisco2600ModulePCIAndEEPROM(t *testing.T) {
	for _, test := range []struct {
		name  string
		ports int
		id    uint16
	}{
		{"nm-1e", 1, 0x0143},
		{"nm-4e", 4, 0x0142},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
			if err := m.AttachCisco2600(); err != nil {
				t.Fatal(err)
			}
			if err := m.SetCisco2600Mainboard("2610xm", [6]byte{2, 0, 0, 1, 2, 3}); err != nil {
				t.Fatal(err)
			}
			b, c := m.cisco2600, m.CPUs[0]
			if pins, ok := c.Load(0x680100f0, 4); !ok || pins&0x60000000 != 0x60000000 {
				t.Fatalf("empty module slot input = %#x, %t", pins, ok)
			}
			if err := m.InstallCisco2600EthernetModule(test.name); err != nil {
				t.Fatal(err)
			}
			if pins, ok := c.Load(0x680100f0, 4); !ok || pins&0x60000000 != 0x20000000 {
				t.Fatalf("occupied module slot input = %#x, %t", pins, ok)
			}
			if b.selectedEEPROM() != b.eeprom || b.eeprom.monitorCookie()[7] != 3 {
				t.Fatal("module changed the mainboard identity")
			}
			if !c.Store(cisco2600IOBase+0x14, 1, cisco2600ModuleEnable) || b.selectedEEPROM().words[0] != test.id {
				t.Fatal("slot enable did not select the correct module EEPROM")
			}
			for device := 0; device < 8; device++ {
				want := uint64(0xffffffff)
				if device == 0 || device >= 4 && device < 4+test.ports {
					want = 0x20001022
				}
				if value, ok := c.Load(0x68000000+uint64(device)*0x1000, 4); !ok || value != want {
					t.Fatalf("PCI device %d = %#x, %t, want %#x", device, value, ok, want)
				}
			}
		})
	}
}

func TestCisco2600EtherSwitchEEPROM(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetCisco2600Mainboard("2621xm", [6]byte{2, 1, 2, 3, 4, 0x20}); err != nil {
		t.Fatal(err)
	}
	if err := m.InstallCisco2600EthernetModule("nm-16esw"); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	if !c.Store(cisco2600IOBase+0x14, 1, cisco2600ModuleEnable) {
		t.Fatal("cannot select the expansion EEPROM")
	}
	e := m.cisco2600.selectedEEPROM()
	want := []uint16{0x04ff, 0x4002, 0xa941, 0x0100, 0xc046, 0x0320, 0x003b, 0x3402,
		0x4241, 0x31cf, 0x0602, 0x0102, 0x0304, 0x3043, 0x0011, 0xcb88,
		0x4e4d, 0x2d31, 0x3645, 0x5357, 0x8956, 0x3031, 0x20ff, 0xffff}
	for i, word := range want {
		if e.words[i] != word {
			t.Fatalf("word %d = %#04x, want %#04x", i, e.words[i], word)
		}
	}
}

func TestMPC860DecrementerUsesBoardClockAndAcknowledgesTransition(t *testing.T) {
	m := NewMachine(Config{Memory: 0x10000, PVR: 0x00500202})
	c := m.CPUs[0]
	c.SetDEC(4)
	if c.decAt != 1024 {
		t.Fatalf("decrementer deadline = %d, want 1024 normalized ticks", c.decAt)
	}
	m.tbOffset = 1023
	if c.DEC() != 0 {
		t.Fatalf("DEC before transition = %#x", c.DEC())
	}
	m.tbOffset++
	if value, _ := c.mfspr(268); value != 5 || c.DEC() != 0xffffffff {
		t.Fatalf("time base %d, DEC %#x after transition", value, c.DEC())
	}
	c.Interrupt(VecDecrementer, 0x1000, 0)
	if c.decAt <= int64(m.TB()) || c.DEC() != 0xffffffff {
		t.Fatalf("DEC interrupt did not acknowledge the edge, deadline %d, DEC %#x", c.decAt, c.DEC())
	}
}

func TestCisco2621XMFlashIdentificationAndProgramming(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetCisco2621XMMainboard(); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	const base = cisco2600FlashBase
	if !c.Store(cisco2600IOBase+0x10, 1, 2) {
		t.Fatal("cannot enable flash programming voltage")
	}
	write := func(offset, value uint64) {
		if !c.Store(base+offset, 4, value) {
			t.Fatalf("flash write at %#x failed", offset)
		}
	}
	read := func(offset, want uint64) {
		if value, ok := c.Load(base+offset, 4); !ok || value != want {
			t.Fatalf("flash read at %#x = %#x, %v, want %#x", offset, value, ok, want)
		}
	}
	write(0, 0x90909090)
	read(0, 0x00890089)
	read(4, 0x00170017)
	write(0, 0xffffffff)
	read(4, 0xffffffff)
	write(4, 0x40404040)
	write(4, 0x1a2b3c4d)
	read(4, 0x00800080)
	write(0, 0xffffffff)
	read(4, 0x1a2b3c4d)
	write(0, 0x60606060)
	write(0, 0x00010001)
	read(0, 0x00800080)
	write(0, 0x90909090)
	read(8, 0x00010001)
	write(4, 0x40404040)
	write(4, 0)
	read(4, 0x00920092)
	write(0, 0x50505050)
	write(0, 0x60606060)
	write(0, 0xd0d0d0d0)
	read(0, 0x00800080)
	write(0, 0xffffffff)
	read(4, 0x1a2b3c4d)

	write(0, 0x20202020)
	write(0, 0xd0d0d0d0)
	write(0, 0xffffffff)
	read(4, 0xffffffff)

	const bank = ciscoFlashBank
	write(bank, 0xe8e8e8e8)
	read(bank, 0x00800080)
	write(bank, 0x00010001) // two words per chip
	write(bank+60, 0x12345678)
	write(bank+64, 0xabcdef01)
	write(bank, 0xd0d0d0d0)
	read(bank, 0x00800080)
	read(4, 0xffffffff) // the other bank is still in array mode
	write(bank, 0xffffffff)
	read(bank+60, 0x12345678)
	read(bank+64, 0xabcdef01)
}

func TestCisco2600WICIdentificationOverSPI(t *testing.T) {
	m := NewMachine(Config{Memory: 16 << 20, PVR: 0x00500202})
	if err := m.AttachCisco2600(); err != nil {
		t.Fatal(err)
	}
	if err := m.SetCisco2621XMMainboard(); err != nil {
		t.Fatal(err)
	}
	if err := m.InstallCisco2600WIC1T(0); err != nil {
		t.Fatal(err)
	}
	c := m.CPUs[0]
	const immr = 0x68010000
	const rx, tx, outgoing, incoming = 0x26a0, 0x26a8, 0x2c40, 0x2c48
	write := func(address uint64, size int, value uint64) {
		t.Helper()
		if !c.Store(address, size, value) {
			t.Fatalf("store to %#x failed", address)
		}
	}
	read := func(address uint64, size int, want uint64) {
		t.Helper()
		if got, ok := c.Load(address, size); !ok || got != want {
			t.Fatalf("load from %#x = %#x, %t, want %#x", address, got, ok, want)
		}
	}
	read(cisco2600IOBase+0xc, 1, 0xa2)
	write(immr+0x3d80, 2, rx)
	write(immr+0x3d82, 2, tx)
	write(immr+0x3d86, 2, 4)
	write(immr+0x9c0, 2, 0x0051)
	read(immr+0x9c0, 2, 0x0050)
	write(immr+rx, 4, 0xb0000000)
	write(immr+rx+4, 4, immr+incoming)
	write(immr+tx, 4, 0xb8000004)
	write(immr+tx+4, 4, immr+outgoing)
	write(immr+outgoing, 4, 0x03000000)
	write(cisco2600IOBase+0x10, 1, 0x60)
	write(immr+0xaa0, 2, 0x0f7f)
	write(immr+0xaaa, 1, 3)
	write(immr+0xaad, 1, 0x80)
	read(immr+incoming, 4, 0xffff0102)
	read(immr+rx, 4, 0x30000004)
	read(immr+tx, 4, 0x38000004)
	read(immr+0xaa6, 1, 3)
	read(immr+0x944, 4, mpc8xxSPIInterrupt)
	write(immr+0xaa6, 1, 3)
	read(immr+0x944, 4, 0)
}
