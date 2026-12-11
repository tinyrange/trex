package pdp10

import (
	"fmt"
	"math/bits"

	"github.com/tinyrange/trex/storage"
)

const (
	signBit            = 1 << 35
	consoleInput       = 0o32
	consoleOutput      = 0o33
	consoleValid       = 0o400
	consoleInterrupt   = 0o20
	consolePollPeriod  = 40000
	consoleOutputDelay = 100
	arithmeticTrap     = 0o200
	stackTrap          = 0o400
	arithmeticOverflow = 0o400000
	divideCheck        = 0o40
)

type machine struct {
	ac                                 *[16]uint64
	accumulatorBlocks                  [8][16]uint64
	ubr, ebr                           uint64
	memory                             []uint64
	pc                                 uint64
	flags                              uint64
	console                            []byte
	nextConsolePoll, consoleCompletion uint64
	disk                               rh11
	interrupts                         interrupts
	clock                              clock
	auxiliary                          [8]uint64
	lastFault                          *pageFault
	lastInstruction                    uint64
	pxct                               uint64
	trapDispatch                       bool
}

func newMachine(pack storage.Reader) (*machine, error) {
	page, err := readBootstrap(pack)
	if err != nil {
		return nil, err
	}
	m := &machine{memory: make([]uint64, physicalMask+1), pc: bootAddress}
	m.ac = &m.accumulatorBlocks[0]
	m.auxiliary[6] = 0o376000
	m.memory[0o36] = rhBase
	m.disk.units[0].pack = pack
	m.disk.reset()
	m.disk.pageMap[1] = 0o140001
	m.disk.units[0].volumeValid = true
	copy(m.memory[bootAddress:], page[:])
	return m, nil
}

func signed(word uint64) int64 {
	return int64(word<<28) >> 28
}

func (m *machine) accumulatorBank(previous bool) *[16]uint64 {
	if previous && m.ebr&enablePaging != 0 {
		return &m.accumulatorBlocks[(m.ubr>>24)&7]
	}
	return m.ac
}

func (m *machine) read(address uint64) uint64 {
	return m.readContext(address, false)
}

func (m *machine) readContext(address uint64, previous bool) uint64 {
	address &= halfMask
	if address < uint64(len(m.ac)) {
		return m.accumulatorBank(previous)[address]
	}
	address, _ = m.translate(address, false, previous)
	return m.memory[address]
}

func (m *machine) write(address, value uint64) {
	m.writeContext(address, value, false)
}

func (m *machine) writeContext(address, value uint64, previous bool) {
	address &= halfMask
	value &= wordMask
	if address < uint64(len(m.ac)) {
		m.accumulatorBank(previous)[address] = value
		return
	}
	address, _ = m.translate(address, true, previous)
	m.memory[address] = value
}

func (m *machine) receiveConsole(value byte) {
	m.memory[consoleInput] = consoleValid | uint64(value&0x7f)
	m.interrupts.aprStatus |= consoleInterrupt
}

func (m *machine) serviceConsole() {
	if m.memory[consoleOutput]&consoleValid != 0 {
		if m.consoleCompletion == 0 {
			m.consoleCompletion = m.clock.ticks + consoleOutputDelay
		}
	} else if m.memory[consoleInput]&consoleValid == 0 {
		m.nextConsolePoll = m.clock.ticks + 1
	}
}

func (m *machine) inputPollDue() bool {
	if m.clock.ticks < m.nextConsolePoll {
		return false
	}
	m.nextConsolePoll = m.clock.ticks + consolePollPeriod
	return m.memory[consoleInput]&consoleValid == 0
}

func (m *machine) advanceConsole() {
	if m.consoleCompletion != 0 && m.clock.ticks >= m.consoleCompletion {
		m.console = append(m.console, byte(m.memory[consoleOutput])&0x7f)
		m.memory[consoleOutput] = 0
		m.consoleCompletion = 0
		m.interrupts.aprStatus |= consoleInterrupt
	}
}

func (m *machine) effectiveWord(instruction uint64) (uint64, error) {
	return m.effectiveWordContext(instruction, m.pxct&0o10 != 0)
}

func (m *machine) effectiveWordContext(instruction uint64, previous bool) (uint64, error) {
	bank := m.accumulatorBank(previous)
	for depth := 0; depth < 64; depth++ {
		word := instruction
		if index := instruction >> 18 & 15; index != 0 {
			word = ((instruction & halfMask) + bank[index]) & wordMask
		}
		if instruction&(1<<22) == 0 {
			return word, nil
		}
		instruction = m.readContext(word&halfMask, previous)
	}
	return 0, fmt.Errorf("effective address indirection exceeded 64 levels")
}

func (m *machine) effective(instruction uint64) (uint64, error) {
	word, err := m.effectiveWord(instruction)
	return word & halfMask, err
}

func (m *machine) ioAddress(instruction uint64) uint64 {
	address := instruction & halfMask
	previous := m.pxct&0o10 != 0
	bank := m.accumulatorBank(previous)
	if index := instruction >> 18 & 15; index != 0 {
		address += bank[index]
		if signed(bank[index]) < 0 {
			address &= halfMask
		}
	}
	if instruction&(1<<22) != 0 {
		return m.readContext(address, previous)
	}
	return address
}

func (m *machine) readOperand(address uint64) uint64 {
	return m.readContext(address, m.pxct&4 != 0)
}

func (m *machine) writeOperand(address, value uint64) {
	m.writeContext(address, value, m.pxct&4 != 0)
}

func (m *machine) operand(mode, address uint64) uint64 {
	if mode == 1 {
		return address & halfMask
	}
	return m.readOperand(address)
}

func (m *machine) setFlags(word uint64, preserveUser bool) {
	flags := (word >> 18) & 0o777740
	if preserveUser && m.flags&userMode != 0 {
		flags |= userMode
		if m.flags&0o4000 == 0 {
			flags &^= 0o4000
		}
	}
	m.flags = flags
}

func (m *machine) result(ac, address, mode, value uint64) {
	if mode >= 2 {
		m.writeOperand(address, value)
	}
	if mode != 2 {
		m.ac[ac] = value & wordMask
	}
}

func condition(code uint64, value int64) bool {
	switch code & 7 {
	case 1:
		return value < 0
	case 2:
		return value == 0
	case 3:
		return value <= 0
	case 4:
		return true
	case 5:
		return value >= 0
	case 6:
		return value != 0
	case 7:
		return value > 0
	}
	return false
}

func (m *machine) step() (err error) {
	pc := m.pc
	m.lastInstruction = 0
	var instruction uint64
	defer func() {
		if recovered := recover(); recovered != nil {
			if fault, ok := recovered.(pageFault); ok {
				fault.pc, fault.instruction = pc, instruction
				m.lastFault = &fault
				if !m.handlePageFault(fault, pc) {
					m.pc = pc
					err = fmt.Errorf("KS10 PC %06o: %w", pc, fault)
				}
				return
			}
			panic(recovered)
		}
	}()
	if m.clock.tick() {
		m.interrupts.aprStatus |= 0o40
	}
	m.advanceConsole()
	if interrupted, err := m.pendingInterrupt(); interrupted || err != nil {
		return err
	}
	instruction = m.read(pc)
	if m.ebr&enablePaging != 0 && m.flags&(arithmeticTrap|stackTrap) != 0 {
		base := m.ebr & pageMask
		if m.flags&userMode != 0 {
			base = m.ubr & pageMask
		}
		vector := base<<9 + 0o420 + (m.flags>>7)&3
		instruction = m.memory[vector]
		if instruction == 0 {
			return fmt.Errorf("KS10 PC %06o: empty trap vector %06o with flags %06o", pc, vector, m.flags)
		}
		m.flags &^= arithmeticTrap | stackTrap
		m.trapDispatch = true
		defer func() { m.trapDispatch = false }()
	} else {
		m.pc = (pc + 1) & halfMask
	}
	m.lastInstruction = instruction
	if err := m.execute(instruction, 0); err != nil {
		m.pc = pc
		return fmt.Errorf("KS10 PC %06o instruction %012o: %w", pc, instruction, err)
	}
	return nil
}

func (m *machine) execute(instruction uint64, depth int) error {
	if depth > 20 {
		return fmt.Errorf("XCT recursion limit")
	}
	operation := instruction >> 27
	ac := instruction >> 23 & 15
	if m.flags&(userMode|0o4000) != userMode && (operation >= 0o710 && operation <= 0o715 || operation >= 0o720 && operation <= 0o725) {
		return m.unibus(instruction, ac, operation)
	}
	address, err := m.effective(instruction)
	if err != nil {
		return err
	}
	var operand uint64
	register := m.ac[ac]
	mode := operation & 3
	skip := false
	switch {
	case operation != 0 && operation < 0o40:
		word := instruction&^(1<<23-1) | address
		m.writeContext(0o40, word, false)
		return m.execute(m.read(0o41), depth+1)
	case operation == 0 || operation >= 0o40 && operation < 0o100:
		return m.monitorUUO(instruction, address)
	case operation >= 0o700 && m.flags&(userMode|0o4000) == userMode:
		return m.monitorUUO(instruction, address)
	case operation == 0o105: // ADJSP
		left := ((register >> 18) + address) & halfMask
		right := (register + address) & halfMask
		if (left^(register>>18))&0o400000 != 0 && (left^address)&0o400000 == 0 {
			m.flags |= stackTrap
		}
		m.ac[ac] = left<<18 | right
	case operation == 0o117:
		m.divideDouble(ac, address)
	case operation == 0o123:
		skip, err = m.extend(ac, address)
		if err != nil {
			return err
		}
	case operation == 0o120 || operation == 0o121 || operation == 0o124 || operation == 0o125:
		next := (ac + 1) & 15
		var high, low uint64
		if operation < 0o124 {
			high, low = m.readOperand(address), m.readOperand(address+1)
		} else {
			high, low = register, m.ac[next]
		}
		if operation&1 != 0 {
			low = -low & (signBit - 1)
			high = ^high
			if low == 0 {
				high++
			}
			high &= wordMask
		}
		if operation < 0o124 {
			m.ac[ac], m.ac[next] = high, low
		} else {
			last := (address + 1) & halfMask
			if last >= uint64(len(m.ac)) {
				m.translate(last, true, m.pxct&4 != 0)
			}
			m.writeOperand(address, high)
			m.writeOperand(last, low)
		}
	case operation >= 0o133 && operation <= 0o137:
		pointer := m.readOperand(address)
		if operation == 0o133 {
			if ac == 0 {
				m.writeOperand(address, nextByte(pointer))
			} else if adjusted, ok := adjustedByte(pointer, signed(register)); ok {
				m.ac[ac] = adjusted
			} else {
				m.flags |= arithmeticOverflow | arithmeticTrap | divideCheck
			}
			return nil
		}
		increment := operation == 0o134 || operation == 0o136
		if increment && m.flags&firstPartDone == 0 {
			pointer = nextByte(pointer)
			m.writeOperand(address, pointer)
			m.flags |= firstPartDone
		}
		if operation == 0o134 || operation == 0o135 {
			byteAddress, err := m.effectiveWordContext(pointer, m.pxct&2 != 0)
			if err != nil {
				return err
			}
			mask := uint64(1)<<(pointer>>24&63) - 1
			m.ac[ac] = m.readContext(byteAddress, m.pxct&1 != 0) >> (pointer >> 30) & mask
		}
		if operation == 0o136 || operation == 0o137 {
			if err := m.depositByte(pointer, register); err != nil {
				return err
			}
		}
		if increment {
			m.flags &^= firstPartDone
		}
	case operation >= 0o220 && operation <= 0o227:
		operand = m.operand(mode, address)
		high, low, overflow := multiply(signed(register), signed(operand))
		if operation < 0o224 {
			low = high<<35 | low&(signBit-1)
			overflow = signed(high) != signed(low)>>35
			m.result(ac, address, mode, low)
		} else {
			m.result(ac, address, mode, high)
			if mode != 2 {
				m.ac[(ac+1)&15] = low
			}
		}
		if overflow {
			m.flags |= arithmeticOverflow | arithmeticTrap
		}
	case operation >= 0o230 && operation <= 0o237:
		dividend := signed(register)
		divisor := signed(m.operand(mode, address))
		var quotient, remainder int64
		var valid bool
		if operation < 0o234 {
			valid = divisor != 0 && (dividend != -signBit || divisor != -1)
			if valid {
				quotient, remainder = dividend/divisor, dividend%divisor
			}
		} else {
			quotient, remainder, valid = dividePair(register, m.ac[(ac+1)&15], divisor)
		}
		if !valid {
			m.flags |= arithmeticOverflow | arithmeticTrap | divideCheck
			return nil
		}
		m.result(ac, address, mode, uint64(quotient))
		if mode != 2 {
			m.ac[(ac+1)&15] = uint64(remainder) & wordMask
		}
	case operation >= 0o200 && operation <= 0o217:
		var value uint64
		if mode != 2 {
			value = m.operand(mode, address)
		}
		switch (operation - 0o200) >> 2 {
		case 1:
			value = (value<<18 | value>>18) & wordMask
		case 2:
			value = -value & wordMask
		case 3:
			if signed(value) < 0 {
				value = -value & wordMask
			}
		}
		if mode == 2 {
			if operation >= 0o204 && operation <= 0o207 {
				register = (register<<18 | register>>18) & wordMask
			}
			if operation >= 0o210 && (operation < 0o214 || signed(register) < 0) {
				register = -register & wordMask
			}
			value = register
		}
		if mode == 3 && ac == 0 {
			mode = 2
		}
		m.result(ac, address, mode, value)
	case operation == 0o240 || operation == 0o241 || operation == 0o242:
		count := shiftCount(address)
		switch {
		case operation == 0o241:
			count = (count%36 + 36) % 36
			register = register<<count | register>>(36-count)
		case count < 0 && operation == 0o240:
			register = uint64(signed(register) >> -count)
		case count < 0:
			register >>= -count
		case operation == 0o240:
			register = register&signBit | (register<<count)&(signBit-1)
		default:
			register <<= count
		}
		m.ac[ac] = register & wordMask
	case operation == 0o243: // JFFO
		m.ac[(ac+1)&15] = 0
		if register != 0 {
			m.ac[(ac+1)&15] = uint64(bits.LeadingZeros64(register) - 28)
			m.pc = address
		}
	case operation >= 0o244 && operation <= 0o246:
		count := shiftCount(address)
		next := (ac + 1) & 15
		var high, low uint64
		switch operation {
		case 0o244:
			var overflow bool
			high, low, overflow = shiftArithmeticPair(register, m.ac[next], count)
			if overflow {
				m.flags |= arithmeticOverflow | arithmeticTrap
			}
		case 0o245:
			count = (count%72 + 72) % 72
			leftHigh, leftLow := shiftDouble(register, m.ac[next], count)
			rightHigh, rightLow := shiftDouble(register, m.ac[next], count-72)
			high, low = leftHigh|rightHigh, leftLow|rightLow
		case 0o246:
			high, low = shiftDouble(register, m.ac[next], count)
		}
		m.ac[ac], m.ac[next] = high, low
	case operation == 0o250:
		m.ac[ac] = m.readOperand(address)
		m.writeOperand(address, register)
	case operation == 0o251:
		m.blockTransfer(ac, address)
	case operation == 0o252 || operation == 0o253:
		m.ac[ac] = incrementBoth(register)
		if (signed(m.ac[ac]) < 0) == (operation == 0o253) {
			m.pc = address & halfMask
		}
	case operation == 0o254:
		switch ac {
		case 0, 1:
			m.pc = address & halfMask
		case 2, 0o12:
			word, err := m.effectiveWord(instruction)
			if err != nil {
				return err
			}
			m.setFlags(word, true)
			m.pc = address
			if ac == 0o12 {
				m.interrupts.dismiss()
			}
		case 4:
			return fmt.Errorf("HALT target %06o", address&halfMask)
		case 5, 6:
			word, target := m.readOperand(address), m.readOperand(address+1)
			m.setFlags(word, ac == 5)
			m.pc = target & halfMask
			if ac == 6 {
				m.interrupts.dismiss()
			}
		case 7:
			word, target := m.readOperand(address+2), m.readOperand(address+3)
			m.writeOperand(address, m.flags<<18)
			m.writeOperand(address+1, m.pc)
			m.setFlags(word, false)
			m.pc = target & halfMask
		case 0o10:
			m.interrupts.dismiss()
			m.pc = address
		case 0o14:
			m.writeOperand(address, m.flags<<18)
		case 0o15:
			if m.ebr&klPaging == 0 {
				return fmt.Errorf("XJRST requires KL paging")
			}
			m.pc = m.readOperand(address) & halfMask
		default:
			return fmt.Errorf("unsupported JRST function %o", ac)
		}
	case operation == 0o255:
		if mask := ac << 14; m.flags&mask != 0 {
			m.flags &^= mask
			m.pc = address & halfMask
		}
	case operation == 0o256:
		next := m.readOperand(address)
		oldContext := m.pxct
		if m.flags&userMode == 0 {
			m.pxct |= ac
		}
		defer func() { m.pxct = oldContext }()
		return m.execute(next, depth+1)
	case operation == 0o257:
		m.ac[ac] = m.mapAddress(address)
	case operation >= 0o260 && operation <= 0o267:
		if operation <= 0o261 {
			stack := incrementBoth(register)
			if operation == 0o260 {
				m.writeContext(stack, m.flags<<18|m.pc, m.pxct&1 != 0)
				m.pc = address & halfMask
			} else {
				m.writeContext(stack, m.readOperand(address), m.pxct&1 != 0)
			}
			m.ac[ac] = stack
		} else if operation <= 0o263 {
			top := m.readContext(register, m.pxct&1 != 0)
			if operation == 0o262 {
				m.writeOperand(address, top)
			} else {
				m.pc = top & halfMask
			}
			m.ac[ac] = decrementBoth(register)
		} else {
			switch operation {
			case 0o264:
				m.writeOperand(address, m.flags<<18|m.pc)
				m.pc = (address + 1) & halfMask
			case 0o265:
				m.ac[ac] = m.flags<<18 | m.pc
				m.pc = address & halfMask
			case 0o266:
				m.writeOperand(address, register)
				m.ac[ac] = (address&halfMask)<<18 | m.pc
				m.pc = (address + 1) & halfMask
			case 0o267:
				m.ac[ac] = m.readOperand(register >> 18)
				m.pc = address & halfMask
			}
		}
	case operation >= 0o270 && operation <= 0o277:
		operand = m.operand(mode, address)
		if operation >= 0o274 {
			operand = -operand
		}
		m.result(ac, address, mode, register+operand)
	case operation >= 0o300 && operation <= 0o377:
		switch operation & 0o370 {
		case 0o300:
			skip = condition(operation, signed(register)-int64(address&halfMask))
		case 0o310:
			operand = m.readOperand(address)
			skip = condition(operation, signed(register)-signed(operand))
		case 0o320:
			if condition(operation, signed(register)) {
				m.pc = address & halfMask
			}
		case 0o330:
			operand = m.readOperand(address)
			if ac != 0 {
				m.ac[ac] = operand
			}
			skip = condition(operation, signed(operand))
		case 0o340, 0o360:
			if operation < 0o360 {
				register++
			} else {
				register--
			}
			m.ac[ac] = register & wordMask
			if condition(operation, signed(register)) {
				m.pc = address & halfMask
			}
		case 0o350, 0o370:
			operand = m.readOperand(address)
			if operation < 0o370 {
				operand++
			} else {
				operand--
			}
			m.writeOperand(address, operand)
			if ac != 0 {
				m.ac[ac] = operand & wordMask
			}
			skip = condition(operation, signed(operand))
		}
	case operation >= 0o400 && operation <= 0o477:
		code := (operation - 0o400) >> 2
		if code&3 != (code>>2)&3 {
			operand = m.operand(mode, address)
		}
		value := uint64(0)
		if code&1 != 0 {
			value |= register & operand
		}
		if code&2 != 0 {
			value |= ^register & operand
		}
		if code&4 != 0 {
			value |= register & ^operand
		}
		if code&8 != 0 {
			value |= ^register & ^operand
		}
		m.result(ac, address, mode, value)
	case operation >= 0o500 && operation <= 0o577:
		// Halfword instructions take the selected half from the source,
		// with the other half preserved, zeroed, set, or sign extended.
		source, destination := register, register
		if mode != 2 {
			source = m.operand(mode, address)
		}
		if mode == 2 {
			destination = m.readOperand(address)
		}
		if mode == 3 {
			destination = source
		}
		right := operation >= 0o540
		cross := operation&4 != 0
		half := source & halfMask
		if right == cross {
			half = source >> 18
		}
		switch (operation >> 3) & 3 {
		case 1:
			destination = 0
		case 2:
			destination = wordMask
		case 3:
			destination = 0
			if half&0o400000 != 0 {
				destination = wordMask
			}
		}
		value := destination&^halfMask | half
		if !right {
			value = destination&halfMask | half<<18
		}
		if mode == 3 && ac == 0 {
			mode = 2
		}
		m.result(ac, address, mode, value)
	case operation >= 0o600 && operation <= 0o677:
		mask := address & halfMask
		if operation&0o10 != 0 {
			mask = m.readOperand(address)
		}
		if operation&1 != 0 {
			mask = (mask<<18 | mask>>18) & wordMask
		}
		switch operation & 6 {
		case 2:
			skip = register&mask == 0
		case 4:
			skip = true
		case 6:
			skip = register&mask != 0
		}
		switch operation & 0o60 {
		case 0o20:
			m.ac[ac] = register &^ mask
		case 0o40:
			m.ac[ac] = register ^ mask
		case 0o60:
			m.ac[ac] = register | mask
		}
	case operation == 0o700:
		return m.interruptControl(ac, address)
	case operation == 0o701:
		return m.pagerControl(ac, address)
	case operation == 0o702:
		return m.timerControl(ac, address)
	case operation == 0o704:
		m.ac[ac] = m.readContext(address, true)
	case operation == 0o705:
		m.writeContext(address, register, true)
	default:
		return fmt.Errorf("unsupported opcode %03o", operation)
	}
	if skip {
		m.pc = (m.pc + 1) & halfMask
	}
	return nil
}

func incrementBoth(word uint64) uint64 {
	return ((word+1<<18)&^halfMask | (word+1)&halfMask) & wordMask
}

func decrementBoth(word uint64) uint64 {
	return ((word-1<<18)&^halfMask | (word-1)&halfMask) & wordMask
}

func shiftCount(address uint64) int {
	count := int(address & 255)
	if address&0o400000 != 0 {
		count -= 256
	}
	return count
}

func shiftDouble(high, low uint64, count int) (uint64, uint64) {
	switch {
	case count >= 36:
		return (low << (count - 36)) & wordMask, 0
	case count > 0:
		return (high<<count | low>>(36-count)) & wordMask, (low << count) & wordMask
	case count <= -36:
		return 0, high >> (-count - 36)
	case count < 0:
		count = -count
		return high >> count, (low>>count | high<<(36-count)) & wordMask
	default:
		return high, low
	}
}

func (m *machine) unibus(instruction, ac, operation uint64) (err error) {
	address := m.ioAddress(instruction)
	busAddress := address
	byteAccess := operation >= 0o720
	function := operation & 7
	var shift uint
	mask := uint64(0xffff)
	if byteAccess {
		busAddress &^= 1
		shift = uint(address&1) * 8
		mask = 255
		// Each range entry in the adapter page map is independently
		// addressable, unlike the byte lanes of a peripheral register.
		if address >= ubaMap && address < ubaMap+64 || address >= uba3Map && address < uba3Map+64 {
			busAddress = address
			shift = 0
		}
	}
	defer func() {
		if _, missing := err.(unibusFault); missing {
			m.disk.missing(address)
			panic(pageFault{address: address, io: true, byteIO: byteAccess})
		}
	}()
	if function == 3 && !byteAccess {
		return m.disk.write(busAddress, m.ac[ac], m.memory)
	}
	word, err := m.disk.read(busAddress)
	if err != nil {
		return err
	}
	value := word >> shift
	if byteAccess {
		value &= mask
	}
	switch function {
	case 0, 1:
		if (value&m.ac[ac] != 0) == (function == 1) {
			m.pc = (m.pc + 1) & halfMask
		}
	case 2:
		m.ac[ac] = value
	case 3:
		masked := (m.ac[ac] & mask) << shift
		return m.disk.write(busAddress, word&^(mask<<shift)|masked, m.memory)
	case 4:
		return m.disk.write(busAddress, word|(m.ac[ac]&mask)<<shift, m.memory)
	case 5:
		return m.disk.write(busAddress, word&^((m.ac[ac]&mask)<<shift), m.memory)
	}
	return nil
}

func (m *machine) blockTransfer(ac, last uint64) {
	source := m.ac[ac] >> 18
	destination := m.ac[ac] & halfMask
	length := int64(last) - int64(destination) + 1
	m.ac[ac] = (uint64(int64(source)+length)&halfMask)<<18 | (last+1)&halfMask
	defer func() {
		if recovered := recover(); recovered != nil {
			if _, ok := recovered.(pageFault); ok {
				m.ac[ac] = (source&halfMask)<<18 | (destination & halfMask)
			}
			panic(recovered)
		}
	}()
	for destination <= last {
		word := m.readContext(source, m.pxct&1 != 0)
		m.writeOperand(destination, word)
		source++
		destination++
	}
}
