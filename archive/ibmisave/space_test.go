package ibmisave

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestRestoreBootstrapSpace(t *testing.T) {
	const saved, installed, library = 0x51000000, 0x72000000, 0x33000000
	for _, typ := range []uint16{0x19c6, 0x19f4} {
		b := make([]byte, 2*pageSize)
		flags := uint32(0x038000b0)
		if typ == 0x19f4 {
			flags = 0x03c00090
		}
		be := binary.BigEndian
		be.PutUint32(b, 0x00010010)
		be.PutUint32(b[4:], flags)
		be.PutUint16(b[34:], typ)
		be.PutUint64(b[8:], saved)
		be.PutUint64(b[0x18:], saved+pageSize)
		be.PutUint64(b[0x70:], saved)
		be.PutUint64(b[pageSize:], saved+48)
		o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: typ, Sections: []Section{{Address: saved, LogicalSize: uint32(len(b)), Data: starfile.NewReader("space", bytes.NewReader(b))}}}
		r, err := o.RestoreBootstrapSpace(installed, library, 33)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(b))
		if _, err := r.ReadAt(got, 0); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b[256:], got[256:]) || be.Uint64(got[0x18:]) != installed+pageSize || be.Uint64(got[0x68:]) != library || be.Uint32(got[4:]) != flags&^0x00400000 {
			t.Fatalf("unexpected restored %04x space", typ)
		}
		be.PutUint64(b[0x18:], 0)
		if _, err := o.RestoreBootstrapSpace(installed, library, 33); err == nil {
			t.Fatal("accepted missing saved data pointer")
		}
	}
}

func TestDataSpaceRetainsBodyAndBindsProfile(t *testing.T) {
	const source, dest, library, profile = 0x11000000, 0x22000000, 0x33000000, 0x44000000
	data := make([]byte, 3*pageSize)
	be := binary.BigEndian
	be.PutUint64(data, 0x0001001803c00090)
	be.PutUint64(data[8:], source)
	be.PutUint64(data[24:], source+pageSize)
	be.PutUint16(data[34:], 0x1921)
	be.PutUint64(data[0x58:], source)
	be.PutUint64(data[0x70:], source)
	data[0xc8], data[0xd9] = 0xe0, 77
	be.PutUint64(data[2*pageSize:], source)
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x1921, Sections: []Section{{Address: source, LogicalSize: uint32(len(data)), Data: starfile.NewReader("space", bytes.NewReader(data))}}}
	r, err := o.RestoreDataSpace(dest, library, profile, 99)
	if err != nil {
		t.Fatal(err)
	}
	result := make([]byte, r.Size())
	if _, err := r.ReadAt(result, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(result[8:]) != dest || be.Uint64(result[24:]) != dest+pageSize || be.Uint64(result[0x58:]) != profile ||
		be.Uint64(result[0x68:]) != library || be.Uint64(result[0x70:]) != dest || be.Uint64(result[0x80:]) != 99 ||
		result[0xd9] != 0 || data[0xd9] != 77 || !bytes.Equal(data[256:], result[256:]) {
		t.Fatal("incorrect space bindings or data")
	}
	if _, err := o.RestoreDataSpace(dest, library, 0, 99); err == nil {
		t.Fatal("accepted unresolved saved profile")
	}
}

func TestRestoreCommandLinksAndData(t *testing.T) {
	const primary, aux, dest, newAux, lib = 1 << 24, 2 << 24, 3 << 24, 4 << 24, 5 << 24
	h, a := make([]byte, 2*pageSize), make([]byte, 2*pageSize)
	be := binary.BigEndian
	be.PutUint64(h, 0x0001001003880090)
	be.PutUint64(h[8:], primary)
	be.PutUint64(h[24:], primary+pageSize)
	be.PutUint16(h[34:], 0x1905)
	be.PutUint64(h[0x70:], primary)
	be.PutUint64(h[512:], aux)
	be.PutUint64(a, 0x00280010039000a4)
	be.PutUint64(a[8:], primary)
	h[520], a[16], a[pageSize] = 37, 48, 59
	o := Object{Release: 0x4100, TargetRelease: 0x4105, Type: 0x1905, Sections: []Section{
		{Address: primary, LogicalSize: 2 * pageSize, Data: starfile.NewReader("primary", bytes.NewReader(h))},
		{Address: aux, LogicalSize: 2 * pageSize, Data: starfile.NewReader("aux", bytes.NewReader(a))},
	}}
	p, q, err := o.RestoreCommand(dest, newAux, lib, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	hp, aq := make([]byte, p.Size()), make([]byte, q.Size())
	if _, err := p.ReadAt(hp, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ReadAt(aq, 0); err != nil {
		t.Fatal(err)
	}
	if be.Uint64(hp[512:]) != newAux || be.Uint64(aq[8:]) != dest || be.Uint32(aq[4:]) != 0x039800a4 || !bytes.Equal(h[520:], hp[520:]) || !bytes.Equal(a[16:], aq[16:]) {
		t.Fatal("command segment links or payload differ")
	}
	be.PutUint64(a[8:], aux)
	if _, _, err := o.RestoreCommand(dest, newAux, lib, 0, 20); err == nil {
		t.Fatal("accepted auxiliary with incorrect owner")
	}
}

func TestRestoreProductDefinitionBindsQualifiedName(t *testing.T) {
	const saved, installed, lib = 1 << 24, 2 << 24, 3 << 24
	b := make([]byte, 2*pageSize)
	be := binary.BigEndian
	be.PutUint64(b, 0x0001001003800090)
	be.PutUint64(b[8:], saved)
	be.PutUint64(b[24:], saved+pageSize)
	be.PutUint16(b[34:], 0x191b)
	be.PutUint64(b[0x70:], saved)
	putText(t, b[36:66], "QSZ0050")
	body := b[pageSize:]
	putText(t, body[0x100:0x106], "PDO 11")
	copy(body[0x1b2:], b[36:46])
	putText(t, body[0x1c2:0x1cc], "QSYSV5R3M0")
	body[0x1cc] = 77
	obj := Object{Type: 0x191b, RawName: b[36:66], Release: 0x4100, TargetRelease: 0x4105,
		Sections: []Section{{Address: saved, LogicalSize: uint32(len(b)), Data: &starfile.Bytes{Data: b}}}}
	libName := make([]byte, 10)
	putText(t, libName, "QSYS")
	result, err := obj.RestoreProductDefinition(installed, lib, 0, 123, libName)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(body)
	copy(want[0x1c2:], libName)
	got := make([]byte, pageSize)
	if _, err := result.ReadAt(got, pageSize); err != nil || !bytes.Equal(want, got) ||
		bytes.Equal(body[0x1c2:0x1cc], libName) {
		t.Fatal("incorrect restored product body", err)
	}
	body[0x1b2]++
	if _, err := obj.RestoreProductDefinition(installed, lib, 0, 123, libName); err == nil {
		t.Fatal("accepted mismatched product definition name")
	}
}

func TestRestoreInlineDataSpace(t *testing.T) {
	const src, target, library = 1 << 24, 2 << 24, 3 << 24
	b := make([]byte, 2*pageSize)
	be := binary.BigEndian
	be.PutUint64(b, 0x0001001003800090)
	be.PutUint64(b[8:], src)
	be.PutUint64(b[24:], src+256)
	be.PutUint16(b[34:], 0x19da)
	be.PutUint32(b[0x44:], uint32(len(b)-256))
	be.PutUint32(b[0x48:], uint32(len(b)/512))
	be.PutUint64(b[0x70:], src)
	b[256], b[len(b)-1] = 1, 255
	o := Object{Release: 0x4100, TargetRelease: 0x3800, Type: 0x19da, Sections: []Section{{Address: src, LogicalSize: uint32(len(b)), Data: starfile.NewReader("inline", bytes.NewReader(b))}}}
	out, err := o.RestoreDataSpace(target, library, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	result := make([]byte, out.Size())
	if _, err := out.ReadAt(result, 0); err != nil {
		t.Fatal(err)
	}
	if len(result) != len(b)+pageSize || be.Uint16(result[2:]) != 24 || be.Uint32(result[0x44:]) != uint32(len(b)) || be.Uint64(result[24:]) != target+pageSize ||
		!bytes.Equal(result[256:pageSize], make([]byte, pageSize-256)) || !bytes.Equal(result[pageSize:len(result)-256], b[256:]) || !bytes.Equal(result[len(result)-256:], make([]byte, 256)) {
		t.Fatal("incorrect inline data placement")
	}
	be.PutUint32(b[0x44:], uint32(len(b)))
	if _, err := o.RestoreDataSpace(target, library, 0, 1); err == nil {
		t.Fatal("accepted inconsistent inline space length")
	}
}

func TestRestorePartitionValuesUsesSavedDirectory(t *testing.T) {
	const base, installed, library, owner = uint64(0x51000000), uint64(0x72000000), uint64(0x33000000), uint64(0x34000000)
	buf := make([]byte, 13*pageSize)
	be := binary.BigEndian
	be.PutUint16(buf[:], 1)
	be.PutUint16(buf[2:], 13*8)
	be.PutUint32(buf[4:], 0x038200b3)
	be.PutUint64(buf[8:], base)
	be.PutUint64(buf[24:], base+pageSize)
	be.PutUint16(buf[34:], 0x19d2)
	be.PutUint64(buf[0x58:], owner)
	be.PutUint64(buf[0x70:], base)
	body := buf[pageSize:]
	be.PutUint16(body, 0x4020)
	for i, field := range []struct {
		name string
		size int
	}{{"QCONSOLE", 10}, {"QMODEL", 4}, {"QSRLNBR", 8}} {
		d := body[(i+1)*32:]
		putText(t, d[:10], field.name)
		be.PutUint16(d[10:], uint16(32*i))
		be.PutUint16(d[12:], uint16(field.size))
		be.PutUint16(d[14:], 0x8400)
	}
	be.PutUint16(buf[0xa1f5:], 8)
	be.PutUint16(buf[0xa2d4:], 8)
	o := Object{Type: 0x19d2, Name: "QWMSYSVAL", Release: 0x4100, TargetRelease: 0x4105, Sections: []Section{{Address: base, LogicalSize: uint32(len(buf)), Data: &starfile.Bytes{Data: buf}}}}
	values, err := o.RestorePartitionValues(installed, library, owner, 0, "TR00001", "520", "QCONSOLE")
	if err != nil {
		t.Fatal(err)
	}
	got, err := starfile.ReadAll(values)
	if err != nil {
		t.Fatal(err)
	}
	for at, want := range map[int]string{0x5020: "QCONSOLE  ", 0x5040: " 520", 0x5060: " TR00001", 0xa16d: "STR00001"} {
		if gotText := textIdentifier(got[at : at+len(want)]); gotText != strings.TrimRight(want, " ") {
			t.Fatalf("field at %#x = %q", at, gotText)
		}
	}
	if buf[0x5020] != 0 {
		t.Fatal("changed source template")
	}
	be.PutUint16(body[32+10:], 0xffff)
	if _, err := o.RestorePartitionValues(installed, library, owner, 0, "TR00001", "520", "QCONSOLE"); err == nil {
		t.Fatal("accepted an out-of-bounds system value")
	}
}
