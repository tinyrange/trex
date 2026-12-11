package pdp10

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/tinyrange/trex/storage/star"
)

func putWord(data []byte, sector, index int, word uint64) {
	offset := sector*sectorBytes + index*8
	binary.LittleEndian.PutUint64(data[offset:], word)
}

func makePack(home int) *star.Bytes {
	data := make([]byte, 19*sectorBytes)
	putWord(data, home, 0, homeSignature<<18)
	putWord(data, home, 0o103, 14)
	putWord(data, 14, 4, 15)
	putWord(data, 15, 0, 0o201004000501) // MOVEI 1,501 (valid 'A')
	putWord(data, 15, 1, 0o202004000033) // MOVEM 1,33 (CTY output)
	putWord(data, 15, 2, 0o700200012000) // WRAPR (console strobe)
	putWord(data, 15, 3, 0o254200001003) // HALT 1003
	return &star.Bytes{Data: data}
}

func TestRP06Bootstrap(t *testing.T) {
	for _, home := range []int{1, 0o10, 0o12} {
		t.Run(fmt.Sprint(home), func(t *testing.T) {
			m, err := newMachine(makePack(home))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				if err := m.step(); err != nil {
					t.Fatal(err)
				}
			}
			if len(m.console) != 0 {
				t.Fatal("console transfer completed before its device event")
			}
			m.clock.ticks += consoleOutputDelay
			m.advanceConsole()
			if got := string(m.console); got != "A" {
				t.Fatalf("console: got %q, want A", got)
			}
			if err := m.step(); err == nil || m.pc != 0o1003 {
				t.Fatalf("halt at %o: %v", m.pc, err)
			}
		})
	}
}

func TestRH11ReadRP06(t *testing.T) {
	pack := makePack(1)
	putWord(pack.Data, 17, 1, 0o123456765432)
	m, err := newMachine(pack)
	if err != nil {
		t.Fatal(err)
	}
	writes := [][2]uint64{
		{ubaMap + 2, 0o140003},    // Unibus page 2 maps to physical page 3.
		{rhBase + rpWC, 0o177774}, // Read two 36-bit words.
		{rhBase + rpBA, 0o10000},
		{rhBase + rpDA, 17},
		{rhBase + rpCS1, 0o71},
	}
	for _, write := range writes {
		if err := m.disk.write(write[0], write[1], m.memory); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.memory[0o3001]; got != 0o123456765432 {
		t.Errorf("DMA word %012o, want 123456765432", got)
	}
	if got := m.disk.units[0].registers[rpDA]; got != 18 {
		t.Errorf("next sector %d, want 18", got)
	}
	if got := m.disk.registers[rpBA]; got != 0o10010 {
		t.Errorf("next bus address %06o, want 010010", got)
	}
}

func TestRP06RejectsBadWord(t *testing.T) {
	pack := makePack(1)
	putWord(pack.Data, 15, 0, 1<<36)
	if _, err := newMachine(pack); err == nil {
		t.Fatal("accepted bits outside the 36-bit word")
	}
}

func TestKS10KLPaging(t *testing.T) {
	m, err := newMachine(makePack(1))
	if err != nil {
		t.Fatal(err)
	}
	// Executive section zero points to page map 2. Its page 7 maps to
	// physical page 3 with the hardware write-enable bit set.
	m.memory[0o1540] = 0o120000000002
	m.memory[0o2007] = 0o120000000003
	if err := m.pagerControl(4, 0o60001); err != nil {
		t.Fatal(err)
	}
	m.write(0o7024, 0o2222)
	if got := m.memory[0o3024]; got != 0o2222 {
		t.Fatalf("wrote %o, want 2222", got)
	}
}

func TestKS10AccumulatorBlock(t *testing.T) {
	m, err := newMachine(makePack(1))
	if err != nil {
		t.Fatal(err)
	}
	m.ac[1] = 0o123
	m.accumulatorBlocks[7][1] = 0o456
	if err := m.pagerControl(4, enablePaging); err != nil {
		t.Fatal(err)
	}
	m.ac[2] = ubrSetAC | 7<<27 | 3<<24
	if err := m.pagerControl(3, 2); err != nil {
		t.Fatal(err)
	}
	if got := m.ac[1]; got != 0o456 || m.ubr>>24&7 != 3 {
		t.Fatalf("WRUBR selected AC1=%o UBR=%o", got, m.ubr)
	}
	if err := m.pagerControl(4, 0); err != nil {
		t.Fatal(err)
	}
	if got := m.ac[1]; got != 0o123 {
		t.Fatalf("physical mode selected AC1=%o", got)
	}
}

func TestKS10PXCTOperandsUsePreviousACs(t *testing.T) {
	m, err := newMachine(makePack(1))
	if err != nil {
		t.Fatal(err)
	}
	m.memory[0o600] = enablePageAccess | enablePageWrite | 1
	m.memory[0o1000] = 0o256200001002 // PXCT 4,1002
	m.memory[0o1002] = 0o402000000001 // SETZM 1
	m.ubr = 3 << 24
	m.ebr = enablePaging
	m.ac[1] = 0o123
	m.accumulatorBlocks[3][1] = 0o456
	if err := m.step(); err != nil {
		t.Fatal(err)
	}
	if m.ac[1] != 0o123 || m.accumulatorBlocks[3][1] != 0 {
		t.Fatalf("current AC1 %o, previous AC1 %o", m.ac[1], m.accumulatorBlocks[3][1])
	}
}

func TestKS10PXCTBlockTransferUsesSeparateContexts(t *testing.T) {
	m, err := newMachine(makePack(1))
	if err != nil {
		t.Fatal(err)
	}
	m.memory[0o600] = enablePageAccess | enablePageWrite | 1
	m.memory[0o1000] = 0o256200001002 // PXCT 4,1002
	m.memory[0o1002] = 0o251100000003 // BLT 2,3
	m.memory[0o1040] = 0o777
	m.ubr = 3 << 24
	m.ebr = enablePaging
	m.flags = 0o4000 // Previous process uses the user map.
	m.ac[2] = 0o1040<<18 | 3
	if err := m.step(); err != nil {
		t.Fatal(err)
	}
	if got := m.accumulatorBlocks[3][3]; got != 0o777 || m.ac[3] != 0 {
		t.Fatalf("current AC3 %o, previous AC3 %o", m.ac[3], got)
	}
}

func TestKS10MonitorUUORecordsUserContext(t *testing.T) {
	m, err := newMachine(makePack(1))
	if err != nil {
		t.Fatal(err)
	}
	base := uint64(0o3000)
	m.ubr = 3
	m.ebr = enablePaging | klPaging
	m.flags = userMode
	m.pc = 0o1134
	m.memory[base+0o434] = 0o12345
	if err := m.execute(0o050040000010, 0); err != nil {
		t.Fatal(err)
	}
	if m.pc != 0o12345 || m.flags != 0o4000 {
		t.Fatalf("monitor UUO resumed at %o with flags %o", m.pc, m.flags)
	}
	if m.memory[base+0o424] != 0o010000050040 || m.memory[base+0o425] != 0o1134 ||
		m.memory[base+0o426] != 0o10 || m.memory[base+0o427] != ubrSetAC|ubrSetBase|3 {
		t.Fatalf("monitor UUO block %o", m.memory[base+0o424:base+0o430])
	}
}
