package sun2

const serialDevice = 0x1002000

func (b *Bus) SerialRegisters() (a, other [16]byte, master, pending byte) {
	return b.serial.Registers()
}

// SerialInput queues characters typed on the console (SCC channel A).
func (b *Bus) SerialInput(data []byte) { b.serial.Receive(data) }
