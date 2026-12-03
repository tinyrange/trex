// Package sunprom implements console services shared by replacement Sun monitors.
package sunprom

import (
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tinyrange/trex/emulator/cpu"
)

// WriteConsole reads 68k C calling-convention arguments from the guest stack.
func WriteConsole(memory cpu.Memory, console io.Writer, sp uint32, formatted bool) error {
	readArg := func() (uint32, error) {
		var p [4]byte
		sp += 4
		err := memory.ReadMemory(uint64(sp), p[:], cpu.Read)
		return binary.BigEndian.Uint32(p[:]), err
	}
	first, err := readArg()
	if err != nil {
		return err
	}
	return Console(memory, console, first, formatted, readArg)
}

func Console(memory cpu.Memory, console io.Writer, first uint32, formatted bool, readArg func() (uint32, error)) error {
	if !formatted {
		_, err := console.Write([]byte{byte(first)})
		return err
	}
	format, err := monitorString(memory, first)
	if err != nil {
		return err
	}
	var text strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			text.WriteByte(format[i])
			continue
		}
		i++
		if i == len(format) {
			return fmt.Errorf("sun monitor: incomplete ROM printf format")
		}
		if format[i] == '%' {
			text.WriteByte('%')
			continue
		}
		v, err := readArg()
		if err != nil {
			return err
		}
		switch format[i] {
		case 'c':
			text.WriteByte(byte(v))
		case 's':
			str, err := monitorString(memory, v)
			if err != nil {
				return err
			}
			text.WriteString(str)
		case 'd':
			text.WriteString(strconv.FormatInt(int64(int32(v)), 10))
		case 'u':
			text.WriteString(strconv.FormatUint(uint64(v), 10))
		case 'x':
			text.WriteString(strconv.FormatUint(uint64(v), 16))
		default:
			return fmt.Errorf("sun monitor: unsupported ROM printf conversion %%%c", format[i])
		}
		if text.Len() > 65536 {
			return fmt.Errorf("sun monitor: ROM printf output too large")
		}
	}
	_, err = io.WriteString(console, text.String())
	return err
}

func monitorString(memory cpu.Memory, address uint32) (string, error) {
	var text strings.Builder
	var p [1]byte
	for i := uint32(0); i < 65536; i++ {
		if err := memory.ReadMemory(uint64(address+i), p[:], cpu.Read); err != nil {
			return "", err
		}
		if p[0] == 0 {
			return text.String(), nil
		}
		text.WriteByte(p[0])
	}
	return "", fmt.Errorf("sun monitor: unterminated ROM console string")
}
