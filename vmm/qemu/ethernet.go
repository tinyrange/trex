package qemu

import (
	"encoding/binary"
	"io"
	"sync"
	"time"

	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/vmm/ethernet"
)

// QEMU's socket netdev prefixes each Ethernet frame with its 32-bit network-order length.
type ethernetLink struct {
	stream  channel.ByteChannel
	port    ethernet.Endpoint
	stopped chan struct{}
	once    sync.Once
	workers sync.WaitGroup
}

func connectEthernet(stream channel.ByteChannel, port ethernet.Endpoint) *ethernetLink {
	link := &ethernetLink{stream: stream, port: port, stopped: make(chan struct{})}
	link.workers.Go(link.fromGuest)
	link.workers.Go(link.toGuest)
	return link
}
func (l *ethernetLink) stop() {
	l.once.Do(func() {
		close(l.stopped)
		l.stream.Close()
		l.port.Close()
	})
}
func (l *ethernetLink) close() {
	l.stop()
	l.workers.Wait()
}
func (l *ethernetLink) fromGuest() {
	defer l.stop()
	var header [4]byte
	var buf [ethernet.MaxFrame]byte
	for {
		if _, err := io.ReadFull(l.stream, header[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(header[:])
		if size < 14 || size > ethernet.MaxFrame {
			return
		}
		frame := buf[:size]
		if _, err := io.ReadFull(l.stream, frame); err != nil {
			return
		}
		if err := l.port.Send(frame); err != nil {
			return
		}
	}
}
func (l *ethernetLink) toGuest() {
	defer l.stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	var packet [4 + ethernet.MaxFrame]byte
	for {
		select {
		case <-l.stopped:
			return
		case <-tick.C:
		}
		for frame := l.port.Receive(); frame != nil; frame = l.port.Receive() {
			// Some legacy NIC drivers discard runt frames. The switch omits
			// Ethernet padding and the FCS, so supply the on-wire minimum here.
			size := max(60, len(frame))
			binary.BigEndian.PutUint32(packet[:], uint32(size))
			copy(packet[4:], frame)
			clear(packet[4+len(frame) : 4+size])
			if err := channel.WriteAll(l.stream, packet[:4+size]); err != nil {
				return
			}
		}
	}
}
