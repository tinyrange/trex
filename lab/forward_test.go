package lab

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	ccnetwork "j5.nz/cc/network"
)

// A guest stack on the switch serves an echo; the forwarder reaches it from a
// host loopback listener.
func TestForwardReachesGuestPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	segment := newNetworkSegment()
	guestIP := netip.MustParseAddr("10.20.0.150")
	forwardIP := netip.MustParseAddr("10.20.0.240")
	guest, err := ccnetwork.NewStaticPeer(hardwareAddress("lab-forward/guest"), hardwareAddress("guest"), forwardIP, guestIP)
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	port := segment.switcher.Connect()
	go func() {
		for ctx.Err() == nil {
			for f := port.Receive(); f != nil; f = port.Receive() {
				_ = guest.Receive(f)
			}
			for f := guest.Poll(); f != nil; f = guest.Poll() {
				_ = port.Send(f)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	listener, err := guest.ListenTCP(7)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_, _ = io.Copy(conn, conn)
			conn.Close()
		}
	}()

	f := forwards{exposure: Exposure{Bind: netip.MustParseAddr("127.0.0.1")}, endpoints: map[string]*forwardEndpoint{}, listeners: map[string]*forwardListener{}}
	e, err := f.startEndpoint(ctx, "guest", forwardTarget{segment: segment, guestIP: guestIP, ports: []int{7}})
	if err != nil {
		t.Fatal(err)
	}
	if e.localIP != forwardIP {
		t.Fatalf("forwarding address %v, want %v", e.localIP, forwardIP)
	}
	f.endpoints["guest"] = e
	l := f.listen(ctx, e, "guest", 7)
	if l.err != "" {
		t.Fatal(l.err)
	}
	defer f.closeNode("guest")
	conn, err := net.DialTimeout("tcp", l.address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("reply %q, %v", reply, err)
	}
	if got := serviceURL(80, "host:41000"); got != "http://host:41000/" {
		t.Fatalf("web URL %q", got)
	}
}
