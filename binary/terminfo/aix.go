// Package terminfo compiles System V terminal descriptions. The AIX capability
// order comes from the target tic's data tables, preserving its curses ABI.
package terminfo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/tinyrange/trex/binary/xcoff"
	"github.com/tinyrange/trex/storage"
)

type Layout [3][]string

func AIXLayout(src storage.Reader) (Layout, error) {
	var result Layout
	x, err := xcoff.Open(src, 32)
	if err != nil {
		return result, err
	}
	if src.Size() > 8<<20 {
		return result, fmt.Errorf("terminfo: oversize compiler")
	}
	buf, err := io.ReadAll(io.NewSectionReader(src, 0, src.Size()))
	if err != nil {
		return result, err
	}
	be := binary.BigEndian
	pos := int(x.SymbolOffset)
	stringsStart := pos + int(x.Symbols)*18
	if stringsStart+4 > len(buf) {
		return result, fmt.Errorf("terminfo: missing symbol strings")
	}
	n := int(be.Uint32(buf[stringsStart:]))
	if n < 4 || n > len(buf)-stringsStart {
		return result, fmt.Errorf("terminfo: invalid symbol strings")
	}
	names := buf[stringsStart : stringsStart+n]
	var data []byte
	values := map[string]int{}
	for i := 0; i < int(x.Symbols); {
		p := buf[pos+i*18:]
		i += 1 + int(p[17])
		section := int(be.Uint16(p[12:]))
		if p[16] != 2 || section < 1 || section > len(x.Sections) || x.Sections[section-1].Name != ".data" {
			continue
		}
		s := x.Sections[section-1]
		data = buf[s.FileOffset:][:s.Size]
		name := strings.TrimRight(string(p[:8]), "\x00")
		if be.Uint32(p) == 0 {
			off := int(be.Uint32(p[4:]))
			if off < 4 || off >= n {
				return result, fmt.Errorf("terminfo: invalid symbol name")
			}
			end := bytes.IndexByte(names[off:], 0)
			if end < 0 {
				return result, fmt.Errorf("terminfo: unterminated symbol")
			}
			name = string(names[off : off+end])
		}
		values[name] = int(be.Uint32(p[8:])) - int(s.VirtualAddress)
	}
	for k, kind := range []string{"bool", "num", "str"} {
		table, found := values[kind+"names"]
		if !found || table < 0 || table > len(data)-4 {
			return result, fmt.Errorf("terminfo: missing %s capability table", kind)
		}
		for i := 0; ; i++ {
			if i >= 4096 || i >= (len(data)-table)/4 {
				return result, fmt.Errorf("terminfo: unterminated %s table", kind)
			}
			if be.Uint32(data[table+i*4:]) == 0 {
				if i == 0 {
					return result, fmt.Errorf("terminfo: empty %s table", kind)
				}
				break
			}
			p := int(be.Uint32(data[table+4*i:]))
			if p < 0 || p >= len(data) {
				return result, fmt.Errorf("terminfo: invalid capability pointer")
			}
			end := bytes.IndexByte(data[p:], 0)
			if end < 1 || end > 64 {
				return result, fmt.Errorf("terminfo: invalid capability name")
			}
			result[k] = append(result[k], string(data[p:p+end]))
		}
	}
	return result, nil
}
