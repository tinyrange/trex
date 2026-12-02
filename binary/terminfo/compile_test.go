package terminfo

import (
	"encoding/binary"
	"testing"
)

func TestCompileInheritanceAndEscapes(t *testing.T) {
	layout := Layout{{"am", "bw"}, {"cols"}, {"clear", "cr"}}
	source := "child|term|Test terminal,\n\tam@, cols#100, cols#20, use=base,\nbase|Base terminal,\n\tam, bw, cols#80, clear=\\E[H\\,x , cr=^M,\n"
	entries, err := Compile(layout, []string{source})
	if err != nil {
		t.Fatal(err)
	}
	e := entries[0]
	if len(entries) != 2 || len(e.Names) != 2 || e.Names[1] != "term" {
		t.Fatal("aliases")
	}
	le := binary.LittleEndian
	p := 12 + int(le.Uint16(e.Data[2:]))
	if e.Data[p] != 0 || e.Data[p+1] != 1 {
		t.Fatal("boolean override")
	}
	p = (p + 3) &^ 1
	if le.Uint16(e.Data[p:]) != 100 {
		t.Fatal("numeric override")
	}
	stringTable := e.Data[p+6:]
	clear := le.Uint16(e.Data[p+2:])
	cr := le.Uint16(e.Data[p+4:])
	if string(stringTable[clear:clear+7]) != "\x1b[H,x \x00" || stringTable[cr] != 13 {
		t.Fatal("string capability")
	}
}
