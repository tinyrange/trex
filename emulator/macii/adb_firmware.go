package macii

import (
	"fmt"

	adbwire "github.com/tinyrange/trex/emulator/adb"
	"github.com/tinyrange/trex/emulator/pic1654"
	"github.com/tinyrange/trex/emulator/via6522"
)

// adbFirmware connects the original Apple 342S0440-B transceiver to VIA1.
type adbFirmware struct {
	pic     *pic1654.Core
	cable   adbwire.Bus
	phase   byte
	state   byte
	viaData bool
	request byte
}

// ADBStatus records activity on the physical cable when the PIC is attached.
func (b *Bus) ADBStatus() (byte, uint64, uint64) {
	if b.adbFirmware == nil {
		return 0, 0, 0
	}
	return b.adbFirmware.cable.Status()
}

func (b *Bus) KeyCode(code byte, down bool) error {
	if b.adbFirmware == nil {
		return fmt.Errorf("macii: keyboard input requires the ADB firmware")
	}
	if !b.adbFirmware.cable.Key(code, down) {
		return fmt.Errorf("macii: invalid ADB key code or full key queue")
	}
	return nil
}

func (b *Bus) Mouse(dx, dy int, buttons byte) error {
	if b.adbFirmware == nil {
		return fmt.Errorf("macii: mouse input requires the ADB firmware")
	}
	b.adbFirmware.cable.Mouse(dx, dy, buttons)
	return nil
}

func (a *adbFirmware) reset() {
	a.pic.Reset()
	a.cable.Reset()
	a.phase, a.state, a.viaData, a.request = 0, 3, true, 8
}

// tick runs the 3.6864 MHz/8 PIC clock against the 3.13344 MHz board time.
func (a *adbFirmware) tick(v *via6522.VIA) {
	a.phase += 5
	if a.phase < 34 {
		return
	}
	a.phase -= 34
	oldA, oldB := a.pic.Ports()
	// RA2 drives the open-collector cable through an inverter.
	line := a.cable.Tick(oldA&4 == 0)
	inputA, inputB := a.state, byte(0)
	if line {
		inputA |= 8
	}
	if a.viaData {
		inputB |= 8
	}
	a.pic.Tick(inputA, inputB, line)
	_, newB := a.pic.Ports()
	if (oldB^newB)&4 != 0 {
		// Only clock the VIA when the physical clock output changes.
		if output, driving := v.ShiftEdge(newB&4 != 0, newB&8 != 0); driving {
			a.viaData = output
		}
	}
	a.request = (newB & 0x10) >> 1
}
