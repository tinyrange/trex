package pdp10

import (
	"fmt"
	"math/big"
)

const (
	extendedLength  = 0o777777777
	extendedFlags   = 0o700000000000
	extendedLeftPad = 0o400000000000
	extendedNonzero = 0o200000000000
	extendedMinus   = 0o100000000000
	firstPartDone   = 0o20000
)

func nextByte(pointer uint64) uint64 {
	position := pointer >> 30
	size := pointer >> 24 & 63
	if position >= size {
		position -= size
	} else {
		position = (36 - size) & 63
		pointer = pointer&^halfMask | (pointer+1)&halfMask
	}
	return pointer&(1<<30-1) | position<<30
}

func adjustedByte(pointer uint64, displacement int64) (uint64, bool) {
	position := int64(pointer >> 30)
	size := int64(pointer >> 24 & 63)
	if size == 0 {
		return pointer, true
	}
	left := (36 - position) / size
	perWord := left + position/size
	if perWord == 0 {
		return 0, false
	}
	index := left + displacement
	word, adjusted := index/perWord, index%perWord
	if adjusted <= 0 {
		adjusted += perWord
		word--
	}
	position = 36 - adjusted*size - (36-position)%size
	offset := (pointer + uint64(word)) & halfMask
	return (pointer & (1<<30 - 1) &^ halfMask) | (uint64(position)&63)<<30 | offset, true
}

func (m *machine) depositByte(pointer, value uint64) error {
	return m.depositByteContext(pointer, value, m.pxct&1 != 0, m.pxct&2 != 0)
}

func (m *machine) depositByteContext(pointer, value uint64, previous, previousIndex bool) error {
	address, err := m.effectiveWordContext(pointer, previousIndex)
	if err != nil {
		return err
	}
	size := pointer >> 24 & 63
	position := pointer >> 30
	mask := uint64(1)<<size - 1
	word := m.readContext(address, previous)
	m.writeContext(address, word&^(mask<<position)|(value&mask)<<position, previous)
	return nil
}

func (m *machine) extend(ac, address uint64) (bool, error) {
	instruction := m.readOperand(address)
	opcode := instruction >> 27
	if opcode >= 1 && opcode <= 7 && opcode != 4 {
		return m.compareStrings(ac, address, opcode)
	}
	if opcode == 0o16 {
		return m.moveStringLeft(ac, address)
	}
	if opcode != 0o12 && opcode != 0o13 {
		return false, fmt.Errorf("unsupported EXTEND function %03o", opcode)
	}
	offset, err := m.effective(instruction)
	if err != nil {
		return false, err
	}
	translated := opcode == 0o13
	return m.convertBinaryDecimal(ac, address, offset, translated)
}

func (m *machine) convertBinaryDecimal(ac, address, offset uint64, translated bool) (bool, error) {
	lowAC := (ac + 1) & 15
	lengthAC := (ac + 3) & 15
	pointerAC := (ac + 4) & 15
	length := m.ac[lengthAC] & extendedLength
	high := int64(m.ac[ac])
	if m.flags&firstPartDone == 0 {
		high = signed(m.ac[ac])
	}
	low := m.ac[lowAC] & (signBit - 1)
	number := new(big.Int).Lsh(big.NewInt(high), 35)
	number.Add(number, new(big.Int).SetUint64(low))
	if m.flags&firstPartDone == 0 {
		negative := number.Sign() < 0
		number.Abs(number)
		digits := uint64(len(number.String()))
		if digits > length {
			return false, nil
		}
		flags := m.ac[lengthAC] & extendedFlags
		if flags&extendedLeftPad != 0 && digits < length {
			padding := m.readOperand(address + 1)
			for length > digits {
				pointer := nextByte(m.ac[pointerAC])
				if err := m.depositByte(pointer, padding); err != nil {
					return false, err
				}
				length--
				m.ac[pointerAC], m.ac[lengthAC] = pointer, flags|length
			}
		}
		if negative {
			flags |= extendedMinus
		}
		if number.Sign() != 0 {
			flags |= extendedNonzero
		}
		m.ac[lengthAC] = flags | digits
		m.ac[ac] = new(big.Int).Rsh(number, 35).Uint64()
		m.ac[lowAC] = number.Uint64() & (signBit - 1)
		m.flags |= firstPartDone
	}
	var decimalPlace, digit, remainder big.Int
	ten := big.NewInt(10)
	for m.ac[lengthAC]&extendedLength != 0 {
		length = m.ac[lengthAC] & extendedLength
		decimalPlace.Exp(ten, new(big.Int).SetUint64(min(length, 22)-1), nil)
		digit.QuoRem(number, &decimalPlace, &remainder)
		value := uint64(int64(digit.Uint64()) + (int64(offset<<46) >> 46))
		if translated {
			value = m.readOperand(offset + digit.Uint64())
			if length == 1 && m.ac[lengthAC]&extendedMinus != 0 {
				value >>= 18
			}
			value &= halfMask
		}
		pointer := nextByte(m.ac[pointerAC])
		if err := m.depositByte(pointer, value); err != nil {
			return false, err
		}
		number.Set(&remainder)
		highRemainder := new(big.Int).Rsh(number, 35).Uint64()
		m.ac[ac], m.ac[lowAC] = highRemainder, number.Uint64()&(signBit-1)
		m.ac[pointerAC] = pointer
		m.ac[lengthAC]--
	}
	m.flags &^= firstPartDone
	return true, nil
}

func (m *machine) loadByte(pointer uint64, previous, previousIndex bool) (uint64, error) {
	address, err := m.effectiveWordContext(pointer, previousIndex)
	if err != nil {
		return 0, err
	}
	mask := uint64(1)<<(pointer>>24&63) - 1
	return (m.readContext(address, previous) >> (pointer >> 30)) & mask, nil
}

func (m *machine) compareStrings(ac, address, opcode uint64) (bool, error) {
	leftCount, leftPointer := ac, (ac+1)&15
	rightCount, rightPointer := (ac+3)&15, (ac+4)&15
	leftFill := m.readOperand(address+1) & (uint64(1)<<(m.ac[leftPointer]>>24&63) - 1)
	rightFill := m.readOperand(address+2) & (uint64(1)<<(m.ac[rightPointer]>>24&63) - 1)
	leftPrevious := m.pxct&2 != 0
	rightPrevious := m.pxct&1 != 0
	previousIndex := m.pxct&0o10 != 0
	if (m.ac[leftCount]|m.ac[rightCount])&^extendedLength != 0 {
		return false, fmt.Errorf("invalid EXTEND string comparison length")
	}
	var delta int64
	for delta == 0 && m.ac[leftCount]|m.ac[rightCount] != 0 {
		left, right := leftFill, rightFill
		leftNext, rightNext := m.ac[leftPointer], m.ac[rightPointer]
		if m.ac[leftCount] != 0 {
			leftNext = nextByte(leftNext)
			value, err := m.loadByte(leftNext, leftPrevious, previousIndex && leftPrevious)
			if err != nil {
				return false, err
			}
			left = value
		}
		if m.ac[rightCount] != 0 {
			rightNext = nextByte(rightNext)
			value, err := m.loadByte(rightNext, rightPrevious, previousIndex && rightPrevious)
			if err != nil {
				return false, err
			}
			right = value
		}
		if m.ac[leftCount] != 0 {
			m.ac[leftCount]--
			m.ac[leftPointer] = leftNext
		}
		if m.ac[rightCount] != 0 {
			m.ac[rightCount]--
			m.ac[rightPointer] = rightNext
		}
		delta = int64(left) - int64(right)
	}
	return condition(opcode, delta), nil
}

func (m *machine) moveStringLeft(ac, address uint64) (bool, error) {
	sourceCount, sourcePointer := ac, (ac+1)&15
	destinationCount, destinationPointer := (ac+3)&15, (ac+4)&15
	if m.ac[destinationCount]&^extendedLength != 0 {
		return false, fmt.Errorf("invalid EXTEND string destination length")
	}
	m.ac[sourceCount] &= extendedLength
	fill := m.readOperand(address + 1)
	sourcePrevious := m.pxct&2 != 0
	destinationPrevious := m.pxct&1 != 0
	previousIndex := m.pxct&0o10 != 0
	for m.ac[destinationCount] != 0 {
		value := fill
		nextSource := m.ac[sourcePointer]
		if m.ac[sourceCount] != 0 {
			nextSource = nextByte(nextSource)
			source, err := m.loadByte(nextSource, sourcePrevious, previousIndex && sourcePrevious)
			if err != nil {
				return false, err
			}
			value = source
		}
		nextDestination := nextByte(m.ac[destinationPointer])
		if err := m.depositByteContext(nextDestination, value, destinationPrevious, previousIndex && destinationPrevious); err != nil {
			return false, err
		}
		if m.ac[sourceCount] != 0 {
			m.ac[sourceCount]--
			m.ac[sourcePointer] = nextSource
		}
		m.ac[destinationCount]--
		m.ac[destinationPointer] = nextDestination
	}
	return m.ac[sourceCount] == 0, nil
}
