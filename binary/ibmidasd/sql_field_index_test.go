package ibmidasd

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestSQLFieldIndex(t *testing.T) {
	row := make([]byte, 272)
	row[0] = 0x80
	copy(row[14:44], cp037("QSYS      QADBIFLD  QDBIFLD   "))
	binary.BigEndian.PutUint16(row[234:], 1)
	binary.BigEndian.PutUint16(row[132:], 9)
	nodes, changes, err := SQLFieldIndex(row)
	if err != nil || changes != [5]uint32{1, 0, 0, 0, 0} {
		t.Fatal(changes, err)
	}
	raw, err := starfile.ReadAll(nodes)
	want := append(bytes.Clone(row[14:34]), 0x80, 1)
	want = append(want, row[34:44]...)
	want = append(want, 0x80, 9, 0, 0, 0, 1)
	if err != nil || !bytes.Contains(raw, want) {
		t.Fatal("missing fixed key with biased signed fields and relative record number", err)
	}
	if _, _, err := SQLFieldIndex(append(bytes.Clone(row), row...)); err == nil {
		t.Error("accepted duplicate field registration")
	}
	row[0] = 0
	if _, _, err := SQLFieldIndex(row); err == nil {
		t.Error("accepted a non-live catalog row")
	}
}

func TestSQLRelatedFieldIndex(t *testing.T) {
	row := make([]byte, 272)
	row[0] = 0x80
	copy(row[14:34], cp037("QRECOVERY QADBERAP  "))
	row[56] = 0x40
	// A file with two fields has two distinct leaves but only one key.
	rows := append(bytes.Clone(row), row...)
	nodes, changes, err := sqlFieldIndex(rows, true)
	if err != nil || changes != [5]uint32{1} || nodes.Size() != 16*PageBytes {
		t.Fatal(changes, err)
	}
}
