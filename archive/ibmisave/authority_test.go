package ibmisave

import (
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestAuthorityChanges(t *testing.T) {
	const address = uint64(0x31000000)
	data := make([]byte, 2*pageSize)
	be := binary.BigEndian
	be.PutUint64(data[24:], address+pageSize)
	be.PutUint16(data[34:], 0x19d5)
	be.PutUint32(data[0x44:], pageSize)
	body := data[pageSize:]
	putText(t, body[:10], "ADDDSTQ")
	be.PutUint16(body[10:], 0x1905)
	putText(t, body[12:22], "QSYS")
	be.PutUint16(body[22:], 2)
	for i, operation := range []byte{0xc7, 0xd9} {
		row := body[24+i*13:]
		putText(t, row[:10], "QPGMR")
		be.PutUint16(row[10:], 0x3810)
		row[12] = operation
	}
	putText(t, body[50:60], "")
	o := Object{Name: "QSYAUTH", Type: 0x19d5, Release: 0x4100, Sections: []Section{{Address: address, LogicalSize: uint32(len(data)), Data: &starfile.Bytes{Data: data}}}}
	ops, err := o.AuthorityChanges()
	if err != nil || len(ops) != 2 || ops[0] != (AuthorityChange{"QSYS", "ADDDSTQ", "QPGMR", 0x1905, 0x3810, true}) || ops[1].Grant {
		t.Fatal(ops, err)
	}
	for _, off := range []int{22, 36, 60} {
		old := body[off]
		body[off] = 0xff
		if _, err := o.AuthorityChanges(); err == nil {
			t.Errorf("accepted invalid field at %d", off)
		}
		body[off] = old
	}
	be.PutUint32(data[0x44:], 50)
	if _, err := o.AuthorityChanges(); err == nil {
		t.Fatal("accepted missing terminator")
	}
}
