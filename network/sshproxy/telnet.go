package sshproxy

import (
	"bufio"
	"encoding/binary"
	"sync"

	"github.com/tinyrange/trex/channel"
)

const (
	iac  = 255
	dont = 254
	do   = 253
	wont = 252
	will = 251
	sb   = 250
	se   = 240

	optionEcho = 1
	optionSGA  = 3
	optionType = 24
	optionNAWS = 31
)

type telnetStream struct {
	channel.ByteChannel
	input       *bufio.Reader
	afterCR     bool
	lastWriteCR bool
	mu          sync.Mutex
	term        string
	size        terminalSize
	local       [256]bool
	remote      [256]bool
}

func newTelnetStream(back channel.ByteChannel, settings terminalSettings) *telnetStream {
	return &telnetStream{
		ByteChannel: back, input: bufio.NewReader(back), term: settings.Term, size: settings.terminalSize,
	}
}

func (t *telnetStream) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		// Return promptly once all already-buffered bytes are consumed.
		if n != 0 && t.input.Buffered() == 0 {
			break
		}
		b, err := t.input.ReadByte()
		if err != nil {
			return n, err
		}
		if b == iac {
			command, err := t.input.ReadByte()
			if err != nil {
				return n, err
			}
			if command != iac {
				if err := t.command(command); err != nil {
					return n, err
				}
				continue
			}
		}
		skip := t.afterCR && b == 0
		t.afterCR = b == '\r'
		if !skip {
			p[n] = b
			n++
		}
	}
	return n, nil
}

func (t *telnetStream) command(command byte) error {
	switch command {
	case will, wont, do, dont:
		option, err := t.input.ReadByte()
		if err != nil {
			return err
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.negotiate(command, option)
	case sb:
		option, first, count, err := t.subnegotiation()
		if err != nil {
			return err
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if option == optionType && t.local[option] && count == 1 && first == 1 { // SEND
			return t.sendOption(optionType, append([]byte{0}, t.term...)) // IS
		}
	}
	return nil
}

func (t *telnetStream) subnegotiation() (option, first byte, count int, err error) {
	option, err = t.input.ReadByte()
	if err != nil {
		return
	}
	for {
		b, readErr := t.input.ReadByte()
		if readErr != nil {
			err = readErr
			return
		}
		if b == iac {
			b, err = t.input.ReadByte()
			if err != nil || b == se {
				return
			}
		}
		if count == 0 {
			first = b
		}
		if count < 2 {
			count++
		}
	}
}

// negotiate accepts only the small set of options needed for terminal I/O.
func (t *telnetStream) negotiate(command, option byte) error {
	var reply byte
	switch command {
	case will:
		if option != optionEcho && option != optionSGA {
			reply = dont
		} else if !t.remote[option] {
			t.remote[option], reply = true, do
		}
	case wont:
		if t.remote[option] {
			t.remote[option], reply = false, dont
		}
	case do:
		if option != optionType && option != optionNAWS && option != optionSGA {
			reply = wont
		} else if !t.local[option] {
			t.local[option], reply = true, will
		}
	case dont:
		if t.local[option] {
			t.local[option], reply = false, wont
		}
	}
	if reply == 0 {
		return nil
	}
	if err := channel.WriteAll(t.ByteChannel, []byte{iac, reply, option}); err != nil {
		return err
	}
	if reply == will && option == optionNAWS {
		return t.sendSize()
	}
	return nil
}

func (t *telnetStream) resize(size terminalSize) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.size = size
	if t.local[optionNAWS] {
		return t.sendSize()
	}
	return nil
}

func (t *telnetStream) sendSize() error {
	var size [4]byte
	binary.BigEndian.PutUint16(size[:2], uint16(min(t.size.Columns, 65535)))
	binary.BigEndian.PutUint16(size[2:], uint16(min(t.size.Rows, 65535)))
	return t.sendOption(optionNAWS, size[:])
}

func (t *telnetStream) sendOption(option byte, data []byte) error {
	frame := []byte{iac, sb, option}
	for _, b := range data {
		if b == iac {
			frame = append(frame, iac)
		}
		frame = append(frame, b)
	}
	return channel.WriteAll(t.ByteChannel, append(frame, iac, se))
}

func (t *telnetStream) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	data := make([]byte, 0, len(p))
	for _, b := range p {
		switch b {
		case '\r':
			data = append(data, '\r', '\n')
		case '\n':
			if !t.lastWriteCR {
				data = append(data, '\r', '\n')
			}
		case iac:
			data = append(data, iac, iac)
		default:
			data = append(data, b)
		}
		t.lastWriteCR = b == '\r'
	}
	if err := channel.WriteAll(t.ByteChannel, data); err != nil {
		return 0, err
	}
	return len(p), nil
}
