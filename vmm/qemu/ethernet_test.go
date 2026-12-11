package qemu

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/tinyrange/trex/vmm/ethernet"
)

func TestEthernetSocketFraming(t *testing.T) {
	s := ethernet.NewSwitch()
	peer := s.Connect()
	defer peer.Close()
	host, guest := net.Pipe()
	link := connectEthernet(host, s.Connect())
	defer link.close()
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	frame := append(bytes.Repeat([]byte{255}, 6), make([]byte, 54)...)
	frame[6] = 2
	if err := peer.Send(frame[:42]); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, len(frame)+4)
	if _, err := io.ReadFull(guest, packet); err != nil || int(binary.BigEndian.Uint32(packet)) != len(frame) || !bytes.Equal(packet[4:], frame) {
		t.Fatalf("outbound packet: %x, %v", packet, err)
	}
	packet[10] = 4
	if _, err := guest.Write(packet[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := guest.Write(packet[2:]); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		if got := peer.Receive(); got != nil {
			if !bytes.Equal(got, packet[4:]) {
				t.Fatalf("incoming packet %x", got)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("incoming frame did not reach Ethernet")
}
