package lab

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/tinyrange/trex/vmm/ethernet"
	ccnetwork "j5.nz/cc/network"
)

// Service is a guest TCP port the lab exposes on the host.
type Service struct {
	Port int `json:"port"`
	// Address is the host:port that reaches the guest port, once listening.
	Address string `json:"address,omitempty"`
	// URL is a link for well-known protocols (web, SSH, Telnet).
	URL string `json:"url,omitempty"`
	// State is "listening", "waiting" (no guest address yet) or an error.
	State string `json:"state"`
}

// Exposure is where exposed guest ports listen on the host.
type Exposure struct {
	// Bind is the host IP to listen on: loopback, or the host's own tailnet
	// address so other tailnet devices can connect.
	Bind netip.Addr
	// Host names the listener in links, for example the tailnet DNS name.
	Host string
}

const maxExposedPorts = 16

func validExpose(ports []int) bool {
	if len(ports) > maxExposedPorts {
		return false
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return false
		}
	}
	return true
}

// forwardEndpoint is one lab TCP/IP endpoint on a guest's switch. It speaks
// only to that guest and carries every exposed port of it.
type forwardEndpoint struct {
	segment *networkSegment
	guestIP netip.Addr
	localIP netip.Addr
	stack   *ccnetwork.Isolated
	port    *ethernet.Port
	cancel  context.CancelFunc
	done    chan struct{}
}

type forwardListener struct {
	listener net.Listener
	address  string
	err      string
}

type forwards struct {
	mu        sync.Mutex
	exposure  Exposure
	endpoints map[string]*forwardEndpoint // by node ID
	listeners map[string]*forwardListener // by node ID and port
}

func listenerKey(node string, port int) string { return node + "\x00" + strconv.Itoa(port) }

// SetExposure selects where exposed guest ports listen. Call it before
// guests start; existing listeners keep their address until re-created.
func (m *Manager) SetExposure(e Exposure) {
	m.forward.mu.Lock()
	defer m.forward.mu.Unlock()
	m.forward.exposure = e
}

// SetExpose replaces the guest TCP ports a node exposes, in the saved draft
// and, for a running node, immediately. It does not restart the guest.
func (m *Manager) SetExpose(id string, ports []int) (View, error) {
	ports = slices.Compact(slices.Sorted(slices.Values(ports)))
	if !validExpose(ports) {
		return View{}, fmt.Errorf("expose up to %d TCP ports from 1 to 65535", maxExposedPorts)
	}
	m.mu.Lock()
	i := slices.IndexFunc(m.draft.Nodes, func(n Node) bool { return n.ID == id })
	if i < 0 {
		m.mu.Unlock()
		return View{}, errors.New("no such machine")
	}
	draft := m.draft.Clone()
	draft.Nodes[i].Expose = ports
	if err := m.save(draft); err != nil {
		m.mu.Unlock()
		return View{}, err
	}
	if j := slices.IndexFunc(m.active.Nodes, func(n Node) bool { return n.ID == id }); j >= 0 {
		m.active.Nodes[j].Expose = slices.Clone(ports)
	}
	m.mu.Unlock()
	m.reconcileForwards()
	return m.View(), nil
}

func (m *Manager) forwardLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			m.closeForwards()
			return
		case <-ticker.C:
			m.reconcileForwards()
		}
	}
}

type forwardTarget struct {
	segment *networkSegment
	guestIP netip.Addr
	ports   []int
}

// reconcileForwards creates and removes endpoints and listeners so that
// every exposed port of a running guest with a known address is reachable.
func (m *Manager) reconcileForwards() {
	m.mu.RLock()
	targets := map[string]forwardTarget{}
	for _, n := range m.active.Nodes {
		if len(n.Expose) == 0 {
			continue
		}
		info := m.nodeViews[n.ID]
		if info.Phase != "running" && info.Phase != "starting" {
			continue
		}
		segment := m.switches[m.active.Network(n.ID)]
		target := forwardTarget{segment: segment, ports: slices.Clone(n.Expose)}
		if segment != nil {
			if ip, err := netip.ParseAddr(m.nodeAddress(n.ID, segment).Address); err == nil && ip.Is4() {
				target.guestIP = ip
			}
		}
		targets[n.ID] = target
	}
	m.mu.RUnlock()

	f := &m.forward
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.endpoints == nil {
		f.endpoints, f.listeners = map[string]*forwardEndpoint{}, map[string]*forwardListener{}
	}
	for id, e := range f.endpoints {
		t, ok := targets[id]
		if !ok || t.segment != e.segment || t.guestIP != e.guestIP {
			f.closeNode(id)
		}
	}
	for key, l := range f.listeners {
		node, port := splitListenerKey(key)
		if t, ok := targets[node]; !ok || !slices.Contains(t.ports, port) {
			if l.listener != nil {
				l.listener.Close()
			}
			delete(f.listeners, key)
		}
	}
	for id, t := range targets {
		if t.segment == nil || !t.guestIP.IsValid() {
			continue
		}
		e := f.endpoints[id]
		if e == nil {
			var err error
			if e, err = f.startEndpoint(m.ctx, id, t); err != nil {
				for _, port := range t.ports {
					f.listeners[listenerKey(id, port)] = &forwardListener{err: err.Error()}
				}
				continue
			}
			f.endpoints[id] = e
		}
		for _, port := range t.ports {
			key := listenerKey(id, port)
			if l := f.listeners[key]; l != nil && l.listener != nil {
				continue
			}
			f.listeners[key] = f.listen(m.ctx, e, id, port)
		}
	}
}

func splitListenerKey(key string) (string, int) {
	for i := len(key) - 1; i >= 0; i-- {
		if key[i] == 0 {
			port, _ := strconv.Atoi(key[i+1:])
			return key[:i], port
		}
	}
	return key, 0
}

// startEndpoint attaches a TCP/IP endpoint for one guest to its switch. Its
// address is in the guest's /24, from .240 to .254, unused by other
// forwarding endpoints on that switch.
func (f *forwards) startEndpoint(ctx context.Context, id string, t forwardTarget) (*forwardEndpoint, error) {
	base := t.guestIP.As4()
	var local netip.Addr
	for octet := 240; octet <= 254; octet++ {
		candidate := netip.AddrFrom4([4]byte{base[0], base[1], base[2], byte(octet)})
		if candidate == t.guestIP || slices.ContainsFunc(mapsValues(f.endpoints), func(e *forwardEndpoint) bool {
			return e.segment == t.segment && e.localIP == candidate
		}) {
			continue
		}
		local = candidate
		break
	}
	if !local.IsValid() {
		return nil, errors.New("no free forwarding address on this switch")
	}
	stack, err := ccnetwork.NewStaticPeer(hardwareAddress(id), hardwareAddress("lab-forward/"+id), t.guestIP, local)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	e := &forwardEndpoint{segment: t.segment, guestIP: t.guestIP, localIP: local, stack: stack,
		port: t.segment.switcher.Connect(), cancel: cancel, done: make(chan struct{})}
	go e.pump(ctx)
	return e, nil
}

func mapsValues(m map[string]*forwardEndpoint) []*forwardEndpoint {
	out := make([]*forwardEndpoint, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// pump moves frames between the switch port and the endpoint's stack.
func (e *forwardEndpoint) pump(ctx context.Context) {
	defer close(e.done)
	for ctx.Err() == nil {
		busy := false
		for frame := e.port.Receive(); frame != nil; frame = e.port.Receive() {
			busy = true
			_ = e.stack.Receive(frame)
		}
		for frame := e.stack.Poll(); frame != nil; frame = e.stack.Poll() {
			busy = true
			_ = e.port.Send(frame)
		}
		if !busy {
			time.Sleep(2 * time.Millisecond)
		}
	}
}

func (e *forwardEndpoint) close() {
	e.cancel()
	<-e.done
	e.stack.Close()
	e.port.Close()
}

// preferredPort keeps a guest port's host port stable across lab restarts
// when it is free.
func preferredPort(id string, port int) int {
	return 40000 + int(crc32.ChecksumIEEE([]byte(listenerKey(id, port)))%20000)
}

func (f *forwards) listen(ctx context.Context, e *forwardEndpoint, id string, port int) *forwardListener {
	bind := f.exposure.Bind
	if !bind.IsValid() {
		bind = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(bind.String(), strconv.Itoa(preferredPort(id, port))))
	if err != nil {
		listener, err = net.Listen("tcp", net.JoinHostPort(bind.String(), "0"))
	}
	if err != nil {
		return &forwardListener{err: err.Error()}
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go relay(ctx, conn, e, port)
		}
	}()
	return &forwardListener{listener: listener, address: listener.Addr().String()}
}

func relay(ctx context.Context, conn net.Conn, e *forwardEndpoint, port int) {
	defer conn.Close()
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	guest, err := e.stack.DialGuest(dial, uint16(port))
	cancel()
	if err != nil {
		return
	}
	defer guest.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(guest, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, guest); done <- struct{}{} }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (f *forwards) closeNode(id string) {
	for key, l := range f.listeners {
		if node, _ := splitListenerKey(key); node == id {
			if l.listener != nil {
				l.listener.Close()
			}
			delete(f.listeners, key)
		}
	}
	if e := f.endpoints[id]; e != nil {
		e.close()
		delete(f.endpoints, id)
	}
}

func (m *Manager) closeForwards() {
	f := &m.forward
	f.mu.Lock()
	defer f.mu.Unlock()
	for id := range f.endpoints {
		f.closeNode(id)
	}
	for key, l := range f.listeners {
		if l.listener != nil {
			l.listener.Close()
		}
		delete(f.listeners, key)
	}
}

// services reports a node's exposed ports for the view.
func (m *Manager) services(n Node) []Service {
	if len(n.Expose) == 0 {
		return nil
	}
	f := &m.forward
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Service, 0, len(n.Expose))
	for _, port := range n.Expose {
		s := Service{Port: port, State: "waiting"}
		if l := f.listeners[listenerKey(n.ID, port)]; l != nil {
			if l.err != "" {
				s.State = l.err
			} else {
				_, hostPort, _ := net.SplitHostPort(l.address)
				host := f.exposure.Host
				if host == "" {
					host, _, _ = net.SplitHostPort(l.address)
				}
				s.State, s.Address = "listening", net.JoinHostPort(host, hostPort)
				s.URL = serviceURL(port, s.Address)
			}
		}
		out = append(out, s)
	}
	return out
}

func serviceURL(port int, address string) string {
	switch port {
	case 80, 8000, 8008, 8080, 8888, 3000, 5000:
		return "http://" + address + "/"
	case 443, 8443:
		return "https://" + address + "/"
	case 22:
		return "ssh://" + address
	case 23:
		return "telnet://" + address
	}
	return ""
}
