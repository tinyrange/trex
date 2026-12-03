package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/tinyrange/trex/binary/ibmidasd"
	starfile "github.com/tinyrange/trex/storage/star"
	"golang.org/x/text/encoding/charmap"
)

// catalogTriggerSpace records the AFTER INSERT, UPDATE and DELETE calls made
// to the database cross-reference notification program. Their system names
// and event ordinals are retained in the QDBFTDS associated with the table.
func catalogTriggerSpace(file, trigger, owner, created, updated uint64, library, table, user, program string, control uint16, beforeUpdateName string) ([]byte, error) {
	if file == 0 || trigger == 0 || owner == 0 || (file|trigger|owner)&segmentOffsetMask != 0 || file == trigger || created > updated {
		return nil, fmt.Errorf("ibmi SQL trigger: invalid placement")
	}
	for _, id := range []string{library, table, user, program} {
		if len(id) == 0 || len(id) > 10 || strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			return nil, fmt.Errorf("ibmi SQL trigger: invalid object name")
		}
	}
	be := binary.BigEndian
	encode := func(s string) []byte { b, _ := charmap.CodePage037.NewEncoder().Bytes([]byte(s)); return b }
	date, err := memberDate(created)
	if err != nil {
		return nil, err
	}
	events := []string{"INSERT", "UPDATE", "DELETE"}
	beforeUpdate := beforeUpdateName != ""
	if beforeUpdate {
		if len(beforeUpdateName) > 128 || strings.Trim(beforeUpdateName, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			return nil, fmt.Errorf("ibmi SQL trigger: invalid trigger name")
		}
		events = []string{"UPDATE"}
	}
	body := make([]byte, 0x2c0+0x440*len(events))
	be.PutUint64(body[8:], file+0x1900)
	be.PutUint32(body[0x38:], uint32(len(body)))
	be.PutUint32(body[0x3c:], uint32(len(events)))
	be.PutUint32(body[0x44:], uint32(len(events)))
	be.PutUint32(body[0x48:], 0x2c0)
	be.PutUint32(body[0x7c:], uint32(len(events)))
	if control == 0 {
		control = 0x1501
		if beforeUpdate {
			control = 0x2d00
		} else if library == "QSYS" {
			control = 0x2c00
		}
	}
	switch control {
	case 0x1501, 0x1f00, 0x2c00, 0x2d00:
	default:
		return nil, fmt.Errorf("ibmi SQL trigger: unknown QDBFTDS control %#x", control)
	}
	be.PutUint32(body[0xbc:], 0x60000000)
	be.PutUint16(body[0xbf:], control)
	if library == "QSYS" {
		be.PutUint32(body[0x44:], 0)
	}
	for i, event := range events {
		off := 0x2c0 + 0x440*i
		eventSlot := strings.IndexByte("IUD", event[0])
		be.PutUint32(body[0x4c+4*eventSlot:], uint32(off))
		if beforeUpdate {
			body[0xbc] |= 0x08
			be.PutUint32(body[0x88+8*eventSlot:], 1)
		} else {
			be.PutUint64(body[0x80+8*eventSlot:], 1)
		}
		row := body[off:]
		copy(row, encode("**TRG-DEF-HEAD**"))
		be.PutUint32(row[20:], 0x440)
		be.PutUint32(row[24:], 0x1d0)
		copy(row[0x50:], encode(fmt.Sprintf("%-10s%-10s", program, "QSYS")))
		be.PutUint32(row[0x68:], uint32(i+1))
		copy(row[0x6c:], encode("DON"))
		copy(row[0x70:], encode("RA"+event[:1]))
		be.PutUint32(row[0xa0:], 0x1d0)
		be.PutUint32(row[0x108:], 0xf2010111)
		copy(row[0x111:], date)
		copy(row[0x11e:], encode(fmt.Sprintf("%-10s", user)))
		be.PutUint32(row[0x130:], 37)
		row[0x134] = 1
		copy(row[0x1d0:], encode("**TRG-NAME-AREA*"))
		be.PutUint32(row[0x1e4:], 0x270)
		be.PutUint32(row[0x1e8:], 10)
		systemName := fmt.Sprintf("Q__%-5s%-10sAFTER_%-12s", library, table, event)
		systemName = strings.ReplaceAll(systemName, " ", "_")
		if beforeUpdate {
			systemName = beforeUpdateName
			copy(row[0x6c:], encode("EON"))
			copy(row[0x70:], encode("RBU"))
			be.PutUint32(row[0x108:], 0xf2011011)
			copy(row[0x128:0x132], bytes.Repeat([]byte{0x40}, 10))
		}
		be.PutUint32(row[0x1ec:], uint32(len(systemName)))
		copy(row[0x22e:], encode(fmt.Sprintf("%-10s", library)))
		copy(row[0x238:0x33a], bytes.Repeat([]byte{0x40}, 0x102))
		copy(row[0x238:], encode(systemName))
	}
	name := bytes.Repeat([]byte{0x40}, 30)
	copy(name, encode("QDBFTDS"))
	h := databaseSpace(0x1960, name, body, trigger, 0, owner, 0xff1c, created)
	be.PutUint32(h[4:], 0x03c000b0)
	be.PutUint16(h[0x42:], 0xb800)
	be.PutUint64(h[0x80:], updated)
	return h, nil
}

// restoreSavedTriggers binds the original DDS external trigger definitions.
// Their creation dates and saved program names survive the restore. Unlike
// the generated SQL cross-reference definitions, this form retains an untagged saved file identity.
func (f DatabaseFile) restoreSavedTriggers(address, owner, updated uint64) ([]byte, error) {
	section := f.savedTriggers.Sections[0]
	if section.Data == nil || section.Data.Size() != int64(section.LogicalSize) || section.LogicalSize > 1<<24 || section.LogicalSize < pageSize+0x168 {
		return nil, fmt.Errorf("ibmi save: invalid external trigger space extent")
	}
	h, err := starfile.ReadAll(section.Data)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint64(h[8:]) != section.Address || be.Uint64(h[24:]) != section.Address+pageSize || be.Uint64(h[0x70:]) != section.Address || be.Uint64(h[0x68:]) != 0 || be.Uint64(h[pageSize+8:])&segmentOffsetMask != 0x1900 {
		return nil, fmt.Errorf("ibmi save: invalid external trigger space bindings")
	}
	rows, err := ibmidasd.SQLTriggerCatalog(h, f.Library, f.Name, "")
	if err != nil {
		return nil, err
	}
	be.PutUint64(h[8:], address)
	be.PutUint64(h[24:], address+pageSize)
	be.PutUint64(h[0x58:], owner)
	be.PutUint64(h[0x70:], address)
	be.PutUint64(h[0x80:], updated)
	be.PutUint16(h[0xa6:], 0)
	be.PutUint16(h[0xf0:], 1)
	body := h[pageSize:]
	body[0x165] |= 0x80
	off := int(be.Uint32(body[0x48:]))
	for range rows {
		row := body[off:]
		if be.Uint32(row[20:]) <= 0x134 {
			return nil, fmt.Errorf("ibmi save: short external trigger definition")
		}
		row[0x134] = 1
		off += int(be.Uint32(row[20:]))
	}
	return h, nil
}
