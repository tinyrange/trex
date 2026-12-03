package ibmisave

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// JournalDefinition holds the journal and saved receiver identities in a
// catalog-only RS540 0901 record. The 0701 receiver has its own descriptor.
type JournalDefinition struct {
	Name, Library, Owner                     string
	MessageQueue, MessageLibrary             string
	Receiver, ReceiverLibrary, ReceiverOwner string
	Public                                   uint16
	Attributes                               []byte
}

func (a *Archive) Journals() ([]JournalDefinition, error) {
	var result []JournalDefinition
	err := a.visitRS540Attributes(0x901, func(source catalogSource, record []byte, attr star.File) error {
		if attr.Size() != 0x210 {
			return fmt.Errorf("ibmi save: unsupported journal attribute length %d", attr.Size())
		}
		data, err := star.ReadAll(attr)
		if err != nil {
			return err
		}
		be := binary.BigEndian
		if be.Uint32(data[4:]) != uint32(len(data)-16) || be.Uint16(data[0x2c:]) != 0xff1c {
			return fmt.Errorf("ibmi save: invalid journal definition for %s", identifier(record[:30]))
		}
		d := JournalDefinition{
			Name: identifier(record[:30]), Library: source.library, Owner: textIdentifier(record[32:62]),
			MessageQueue: textIdentifier(data[0x10:0x1a]), MessageLibrary: textIdentifier(data[0x1a:0x24]),
			Receiver: textIdentifier(data[0x50:0x5a]), ReceiverLibrary: textIdentifier(data[0x5a:0x64]), ReceiverOwner: textIdentifier(data[0x64:0x6e]),
			Public: be.Uint16(data[0x2e:]), Attributes: data[16:],
		}
		result = append(result, d)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
