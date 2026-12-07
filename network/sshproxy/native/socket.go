// Package native adapts host sockets for SSH gateway targets.
package native

import (
	"context"
	"net"
	"time"

	"github.com/tinyrange/trex/channel"
	"github.com/tinyrange/trex/network/sshproxy"
)

// Socket dials a fixed native endpoint for each session.
func Socket(network, address string) sshproxy.DialConn {
	dialer := net.Dialer{Timeout: 12 * time.Second}
	return func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address)
	}
}

// Stream adapts a fixed native endpoint for serial or Telnet.
func Stream(network, address string) sshproxy.OpenStream {
	dial := Socket(network, address)
	return func(ctx context.Context) (channel.ByteChannel, error) {
		return dial(ctx)
	}
}
