package cc

import (
	"github.com/tinyrange/trex/emulator/uart16550"

	"j5.nz/cc/hypervisor"
)

type uart16550Device = uart16550.UART

const serialCapacity = uart16550.CapacityBytes

// serialBIOS implements the firmware's initialization and status services for
// its advertised COM1. Character transfers remain direct UART/channel traffic.
func (p *pc) serialBIOS(function, settings byte, port uint16) (uint16, bool, error) {
	if !p.serial.Attached || port != 0 || (function != 0 && function != 3) {
		return 0, false, nil
	}
	if function == 0 {
		divisor := uint16(0x600 >> (settings >> 5))
		if settings>>5 == 0 {
			divisor = 0x417 // 110 baud
		}
		p.serial.DLL, p.serial.DLM = byte(divisor), byte(divisor>>8)
		p.serial.LCR = settings & 0x1f
	}
	line, err := p.serial.Read(5, p.now())
	if err != nil {
		return 0, true, err
	}
	modem, err := p.serial.Read(6, p.now())
	return uint16(line)<<8 | uint16(modem), true, err
}

func (p *pc) serialIO(ex hypervisor.X86Exit) error {
	for i := uint32(0); i < ex.Count; i++ {
		data := ex.Data[int(i)*int(ex.Size) : int(i+1)*int(ex.Size)]
		if ex.Size != 1 {
			if !ex.Write {
				for j := range data {
					data[j] = 0xff
				}
			}
			continue
		}
		reg := int(ex.Port - 0x3f8)
		if ex.Write {
			if err := p.serial.Write(reg, data[0], p.now(), func(value byte) {
				p.console = append(p.console, value)
				if len(p.console) > 65536 {
					p.console = p.console[len(p.console)-65536:]
				}
			}); err != nil {
				return err
			}
		} else {
			value, err := p.serial.Read(reg, p.now())
			if err != nil {
				return err
			}
			data[0] = value
		}
	}
	return nil
}
