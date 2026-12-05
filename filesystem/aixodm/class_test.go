package aixodm

import (
	"bytes"
	"testing"
)

func TestFixedAndCollectionFields(t *testing.T) {
	b := make([]byte, 4096)
	for k, v := range map[int]uint32{0: 0xdcfac, 12: 0xdcfac, 20: 48, 24: 2, 28: 328, 44: 480, 328: 420, 332: 0, 336: 12, 340: 8, 368: 425, 372: 0, 376: 20, 380: 28, 404: 1} {
		be.PutUint32(b[k:], v)
	}
	copy(b[420:], "name\x00value\x00")
	vc := make([]byte, 4096)
	be.PutUint32(vc, 0xcaa1c)
	be.PutUint32(vc[4:], 4)
	be.PutUint32(vc[24:], 52)
	out, pool, err := Append(b, vc, []map[string]string{{"name": "abcdefgh", "value": "configured"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out[492:500], []byte("abcdefg\x00")) || be.Uint32(out[500:]) != 4 || string(pool[56:66]) != "configured" || be.Uint32(pool[4:]) != 15 {
		t.Fatal("incorrect packed ODM object")
	}
	if be.Uint32(b[4:]) != 0 || be.Uint32(vc[4:]) != 4 {
		t.Fatal("mutated input")
	}
}

func TestStanzaScriptQuotes(t *testing.T) {
	tables, err := Stanzas("* heading\nRule:\n cmd = \"if set\n echo \"a message\"\nfi\"\n phase = 1\n\nRule:\n phase = 2\n")
	if err != nil {
		t.Fatal(err)
	}
	if r := tables["Rule"]; len(r) != 2 || r[0]["cmd"] != "if set\n echo \"a message\"\nfi" || r[1]["phase"] != "2" {
		t.Fatal(tables)
	}
}

// Config_Rules scripts use odmadd escapes and continuation lines.
func TestStanzaEscapes(t *testing.T) {
	tables, err := Stanzas("Config_Rules:\n rule = \"a;b=`x`\\n\\\nif [ $b = no ]\\n\\\nthen c\\011d\\nfi\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := tables["Config_Rules"][0]["rule"]; got != "a;b=`x`\nif [ $b = no ]\nthen c\td\nfi" {
		t.Fatalf("%q", got)
	}
}
