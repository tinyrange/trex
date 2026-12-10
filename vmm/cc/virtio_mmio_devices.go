package cc

import (
	"crypto/rand"
	"fmt"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/channel"
)

func newVirtioMMIOBlock(address uint64, modern bool, disk block.Device, memory virtioDMA, irq func(bool) error) *virtioMMIO {
	device := virtioBlock{disk: disk}
	return &virtioMMIO{
		base: address, modern: modern, memory: memory, irq: irq, deviceID: 2,
		queues: make([]inputQueue, 1), features: device.blockFeatures, config: device.deviceConfig,
		request: func(_ uint16, buffers []virtioBuffer) (uint32, bool, error) {
			n, err := device.request(buffers)
			return n, true, err
		},
	}
}

func newVirtioMMIORNG(address uint64, memory virtioDMA, irq func(bool) error) *virtioMMIO {
	return &virtioMMIO{
		base: address, modern: true, memory: memory, irq: irq, deviceID: 4,
		queues: make([]inputQueue, 1),
		features: func(page uint32) uint32 {
			if page == 1 {
				return 1 // VIRTIO_F_VERSION_1
			}
			return 0
		},
		request: func(_ uint16, buffers []virtioBuffer) (uint32, bool, error) {
			for _, buffer := range buffers {
				if !buffer.write {
					return 0, false, fmt.Errorf("virtio RNG: entropy buffer is read-only")
				}
			}
			var written uint32
			for _, buffer := range buffers {
				n, err := rand.Read(buffer.data)
				if err != nil {
					return 0, false, err
				}
				written += uint32(n)
			}
			return written, true, nil
		},
	}
}

type virtioMMIOConsole struct {
	*virtioMMIO
	port      virtioConsole
	txBlocked bool
}

func newVirtioMMIOConsole(address uint64, stream *channel.Memory, memory virtioDMA, irq func(bool) error) *virtioMMIOConsole {
	c := &virtioMMIOConsole{port: virtioConsole{guest: stream}}
	c.virtioMMIO = &virtioMMIO{
		base: address, modern: true, memory: memory, irq: irq, deviceID: 3,
		queues: make([]inputQueue, 2),
		features: func(page uint32) uint32 {
			if page == 1 {
				return 1 // VIRTIO_F_VERSION_1
			}
			return 0
		},
		request: func(queue uint16, buffers []virtioBuffer) (uint32, bool, error) {
			n, complete, err := c.port.request(queue, buffers)
			if queue == 1 {
				c.txBlocked = !complete
			}
			return n, complete, err
		},
		reset: func() {
			c.txBlocked = false
			c.port.txConsumed = 0
		},
	}
	return c
}

func (c *virtioMMIOConsole) Poll() error {
	if !c.driverReady() {
		return nil
	}
	if c.queues[0].ready && c.port.guest.HasInput() {
		if err := c.process(0); err != nil {
			return err
		}
	}
	if c.queues[1].ready && c.txBlocked {
		capacity, _, err := c.port.guest.WriteCapacity()
		if err != nil {
			return err
		}
		if capacity > 0 {
			return c.process(1)
		}
	}
	return nil
}
