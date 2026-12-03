package ibmisave

import (
	"encoding/binary"
	"fmt"

	"github.com/tinyrange/trex/storage/star"
)

// QueueDefinition describes a catalog-only RS540 job or output queue.
type QueueDefinition struct {
	Name, Owner, Library string
	RawName              []byte
	Public               uint16
	Attributes           []byte // output queue configuration, excluding the 16-byte envelope
}

type JobQueueDefinition = QueueDefinition

// JobQueues reads the common RS540 attributes of each 0e01 catalog record.
func (a *Archive) JobQueues() ([]JobQueueDefinition, error) {
	return a.queueDefinitions(0xe01)
}

// OutputQueues returns the local output queue definitions in the library save.
func (a *Archive) OutputQueues() ([]QueueDefinition, error) {
	return a.queueDefinitions(0xe02)
}

func (a *Archive) queueDefinitions(kind uint16) ([]QueueDefinition, error) {
	var queues []QueueDefinition
	be := binary.BigEndian
	err := a.visitRS540Attributes(kind, func(source catalogSource, record []byte, attr star.File) error {
		var attributes [32]byte
		if _, err := star.ReadFullAt(attr, attributes[:], 0); err != nil {
			return err
		}
		if int64(be.Uint32(attributes[4:])) != attr.Size()-16 || be.Uint16(attributes[16:]) != 0xff1c {
			return fmt.Errorf("ibmi save: invalid queue attributes")
		}
		queue := QueueDefinition{
			Name: identifier(record[:30]), Owner: textIdentifier(record[32:62]),
			Library: source.library, RawName: append([]byte(nil), record[:30]...), Public: be.Uint16(attributes[18:]),
		}
		if kind == 0xe02 {
			if attr.Size() != 16+0x17a4 {
				return fmt.Errorf("ibmi save: unsupported output queue attribute length")
			}
			queue.Attributes = make([]byte, attr.Size()-16)
			if _, err := star.ReadFullAt(attr, queue.Attributes, 16); err != nil {
				return err
			}
		}
		queues = append(queues, queue)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return queues, nil
}
