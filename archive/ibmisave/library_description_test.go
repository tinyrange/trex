package ibmisave

import (
	"bytes"
	"encoding/binary"
	"testing"

	starfile "github.com/tinyrange/trex/storage/star"
)

func TestShortLibraryServiceDescription(t *testing.T) {
	entry := make([]byte, catalogEntrySize)
	putText(t, entry[:30], "QUH0250")
	binary.BigEndian.PutUint16(entry[30:], 0x191d)
	service := make([]byte, 168)
	putText(t, service[:13], "5722SS1V5R4M0")
	putText(t, service[128:136], "50500002")
	var stream []byte
	for _, field := range [][]byte{{0xe3}, service, nil, bytes.Repeat([]byte{0x37}, 370), {0xf0}, nil} {
		stream = binary.BigEndian.AppendUint32(stream, uint32(len(field)))
		stream = append(stream, field...)
	}
	slot, err := descriptionSlot(&starfile.Bytes{Data: stream}, 0, entry, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(slot) != 512 || binary.BigEndian.Uint16(slot[4:]) != 0x191d ||
		binary.BigEndian.Uint32(slot[0x100:]) != 168 || !bytes.Equal(slot[0x104:0x1ac], service) ||
		slot[0x2c] != 0xe3 || slot[0x16] != 0xf0 || binary.BigEndian.Uint16(slot[0x5e:]) != 0 {
		t.Fatal("incorrect installed service or description field")
	}
	full, err := descriptionSlot(&starfile.Bytes{Data: stream}, 0, entry, true)
	if err != nil || len(full) != 1024 || binary.BigEndian.Uint32(full[16:]) != 2 ||
		binary.BigEndian.Uint32(full[0x1f8:]) != 370 || binary.BigEndian.Uint32(full[512:]) != 0xfffffffe ||
		!bytes.Equal(full[0x1fc:512], bytes.Repeat([]byte{0x37}, 4)) || !bytes.Equal(full[516:882], bytes.Repeat([]byte{0x37}, 366)) || full[882] != 0x40 {
		t.Fatal("incorrect saved object references", err)
	}
	for _, damaged := range [][]byte{stream[:len(stream)-1], {0xff, 0xff, 0xff, 0xff}} {
		if _, err := descriptionSlot(&starfile.Bytes{Data: damaged}, 0, entry, false); err == nil {
			t.Fatal("accepted truncated or oversized description")
		}
	}
}

func TestDistributionDescriptionBoundaries(t *testing.T) {
	be := binary.BigEndian
	for _, generation := range []uint16{0x0144, 0x0244, 0x0444} {
		body := catalogFixture(t, 2)
		be.PutUint16(body, generation)
		first := len(body)
		for i := range 2 {
			// Six zero-length fields make a legitimate empty description.
			be.PutUint32(body[catalogPrefixSize+i*catalogEntrySize+75:], uint32(first+24*i))
		}
		section := append(make([]byte, pageSize), body...)
		section = append(section, make([]byte, 48)...)
		src := &starfile.Bytes{Data: section}
		a := Archive{Objects: []Object{{Type: 0x19db, Release: 0x4100, Sections: []Section{{Data: src}}}}}
		slots, err := a.LibraryDescriptionSlots()
		if err != nil || len(slots) != 2 {
			t.Fatalf("generation %#x: %d slots, %v", generation, len(slots), err)
		}
		be.PutUint32(section[pageSize+first+20:], 4)
		if _, err := a.LibraryDescriptionSlots(); err == nil {
			t.Fatal("read description bytes belonging to the next entry")
		}
	}
}
