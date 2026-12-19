package burrow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	gstack "gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// packetPath carries IP packets to and from the server: the session, or a
// pipe in tests.
type packetPath interface {
	WritePacket(ip []byte) error
	ReadPacket(ctx context.Context) ([]byte, error)
}

const nicID = 1

// link is the stack's link endpoint. Outbound packets are handed to the
// outbound pump one at a time, so a writer waits for the pump as it would
// for a device; done releases waiting writers at close. The hand-off
// channel is never closed, so no writer can send on a closed channel.
type link struct {
	*channel.Endpoint
	out  chan *gstack.PacketBuffer
	done chan struct{}
}

func (l *link) WritePackets(pkts gstack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		p := pkt.Clone()
		select {
		case l.out <- p:
			n++
		case <-l.done:
			p.DecRef()
			if n == 0 {
				return 0, &tcpip.ErrClosedForSend{}
			}
			return n, nil
		}
	}
	return n, nil
}

// stack is the userspace network stack and the two pumps that join it to
// a packet path.
type stack struct {
	s    *gstack.Stack
	link *link
	path packetPath
	dns  []netip.Addr

	cancel    context.CancelFunc
	pumps     sync.WaitGroup
	closeOnce sync.Once

	// gate is held for reading while an endpoint is created or a connect
	// started, and for writing by close to set closing. gVisor's Close
	// aborts only the endpoints registered when it runs, and its Wait then
	// waits on any made since, so none may be made once close begins.
	gate    sync.RWMutex
	closing bool

	sent, received, sendErrors, injectErrors atomic.Int64
}

func newStack(path packetPath, local netip.Addr, dns []netip.Addr, mtu int) (*stack, error) {
	if !local.Is4() {
		return nil, fmt.Errorf("burrow: the tunnel address %v is not IPv4", local)
	}
	s := gstack.New(gstack.Options{
		NetworkProtocols:   []gstack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []gstack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		s.Close()
		return nil, fmt.Errorf("burrow: enabling TCP SACK: %v", err)
	}
	l := &link{Endpoint: channel.New(0, uint32(mtu), ""), out: make(chan *gstack.PacketBuffer), done: make(chan struct{})}
	if err := s.CreateNIC(nicID, l); err != nil {
		s.Close()
		return nil, fmt.Errorf("burrow: creating the stack's interface: %v", err)
	}
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(local.AsSlice()).WithPrefix()}
	if err := s.AddProtocolAddress(nicID, addr, gstack.AddressProperties{}); err != nil {
		s.Close()
		return nil, fmt.Errorf("burrow: adding %v: %v", local, err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	ctx, cancel := context.WithCancel(context.Background())
	st := &stack{s: s, link: l, path: path, dns: dns, cancel: cancel}
	st.pumps.Add(2)
	go st.outbound(ctx)
	go st.inbound(ctx)
	return st, nil
}

// outbound moves packets from the stack to the path until close.
func (s *stack) outbound(ctx context.Context) {
	defer s.pumps.Done()
	for {
		var pkt *gstack.PacketBuffer
		select {
		case pkt = <-s.link.out:
		case <-ctx.Done():
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		err := s.path.WritePacket(view.AsSlice())
		view.Release()
		if err != nil {
			s.sendErrors.Add(1)
		} else {
			s.sent.Add(1)
		}
	}
}

// inbound moves IPv4 packets from the path into the stack. Injecting can
// send replies, such as an ICMP echo reply, out through the link.
func (s *stack) inbound(ctx context.Context) {
	defer s.pumps.Done()
	for {
		ip, err := s.path.ReadPacket(ctx)
		if err != nil {
			return
		}
		if len(ip) == 0 || ip[0]>>4 != 4 {
			s.injectErrors.Add(1)
			continue
		}
		pkt := gstack.NewPacketBuffer(gstack.PacketBufferOptions{Payload: buffer.MakeWithData(ip)})
		s.link.InjectInbound(ipv4.ProtocolNumber, pkt)
		// The stack takes its own references to what it keeps; this one is
		// left to the garbage collector. Releasing it here returns its
		// buffers to gVisor's pools on this pump, which measured about 4%
		// slower downloads.
		s.received.Add(1)
	}
}

// close releases waiting writers, stops both pumps, then closes the stack;
// it returns once all have stopped.
func (s *stack) close() {
	s.closeOnce.Do(func() {
		s.gate.Lock()
		s.closing = true
		s.gate.Unlock()
		close(s.link.done)
		s.cancel()
		s.pumps.Wait()
		s.s.Close()
		s.s.Wait()
		s.link.Close()
	})
	s.pumps.Wait()
}

func fullAddr(ap netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
}

// enter holds the gate for an endpoint's creation, or refuses once the
// stack is closing; leave releases it.
func (s *stack) enter() error {
	s.gate.RLock()
	if s.closing {
		s.gate.RUnlock()
		return net.ErrClosed
	}
	return nil
}

func (s *stack) leave() { s.gate.RUnlock() }

func (s *stack) listenTCP(ap netip.AddrPort) (net.Listener, error) {
	if !ap.Addr().Is4() {
		return nil, fmt.Errorf("burrow: %v is not an IPv4 address", ap)
	}
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	l, err := gonet.ListenTCP(s.s, fullAddr(ap), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return tcpListener{l}, nil
}

func (s *stack) listenUDP(ap netip.AddrPort) (net.PacketConn, error) {
	if !ap.Addr().Is4() {
		return nil, fmt.Errorf("burrow: %v is not an IPv4 address", ap)
	}
	la := fullAddr(ap)
	return s.udp(&la, nil)
}

// udpSocket is what one gonet UDP endpoint serves as: a packet socket when
// bound, a connection when dialed.
type udpSocket interface {
	net.Conn
	net.PacketConn
}

// udp makes a UDP endpoint, bound to la or connected to ra.
func (s *stack) udp(la, ra *tcpip.FullAddress) (udpSocket, error) {
	if err := s.enter(); err != nil {
		return nil, err
	}
	defer s.leave()
	c, err := gonet.DialUDP(s.s, la, ra, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return udpConn{c}, nil
}

// dialTCP connects to ra. The endpoint is made and its connect started
// inside the gate; the wait for the handshake is outside it, and ends if
// the stack starts closing.
func (s *stack) dialTCP(ctx context.Context, ra tcpip.FullAddress) (net.Conn, error) {
	if err := s.enter(); err != nil {
		return nil, err
	}
	var wq waiter.Queue
	ep, terr := s.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if terr != nil {
		s.leave()
		return nil, errors.New(terr.String())
	}
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	terr = ep.Connect(ra)
	s.leave()
	if _, started := terr.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ready:
			terr = ep.LastError()
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-s.link.done:
			ep.Close()
			return nil, net.ErrClosed
		}
	}
	if terr != nil {
		ep.Close()
		return nil, errors.New(terr.String())
	}
	return tcpConn{gonet.NewTCPConn(&wq, ep)}, nil
}

// splitDeadline is the deadline for one of several addresses still to try:
// an equal share of the time left, but at least 2 s, or all of it if less.
func splitDeadline(now, deadline time.Time, remaining int) time.Time {
	left := deadline.Sub(now)
	share := left / time.Duration(remaining)
	const floor = 2 * time.Second
	if share < floor {
		share = min(floor, left)
	}
	return now.Add(share)
}

// dialContext dials tcp or udp, optionally suffixed 4 or 6, resolving
// names through the configured DNS servers only. The tunnel is IPv4, so a
// 6 network finds no address.
func (s *stack) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	opErr := func(err error) error { return &net.OpError{Op: "dial", Net: network, Err: err} }
	proto, family := network, ""
	if n := len(network); n > 0 && (network[n-1] == '4' || network[n-1] == '6') {
		proto, family = network[:n-1], network[n-1:]
	}
	if proto != "tcp" && proto != "udp" {
		return nil, opErr(net.UnknownNetworkError(network))
	}
	host, sport, err := net.SplitHostPort(address)
	if err != nil {
		return nil, opErr(err)
	}
	port, err := strconv.ParseUint(sport, 10, 16)
	if err != nil {
		return nil, opErr(fmt.Errorf("invalid port %q", sport))
	}
	ips, err := s.lookup(ctx, host)
	if err != nil {
		return nil, opErr(err)
	}
	var usable []netip.Addr
	for _, ip := range ips {
		if ip.Is4() && family != "6" {
			usable = append(usable, ip)
		}
	}
	var firstErr error
	for i, ip := range usable {
		if err := ctx.Err(); err != nil {
			return nil, opErr(err)
		}
		dctx := ctx
		if dl, ok := ctx.Deadline(); ok && len(usable)-i > 1 {
			var cancel context.CancelFunc
			dctx, cancel = context.WithDeadline(ctx, splitDeadline(time.Now(), dl, len(usable)-i))
			defer cancel()
		}
		ra := fullAddr(netip.AddrPortFrom(ip, uint16(port)))
		var c net.Conn
		if proto == "tcp" {
			c, err = s.dialTCP(dctx, ra)
		} else {
			c, err = s.udp(nil, &ra)
		}
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = opErr(err)
		}
	}
	if firstErr == nil {
		firstErr = opErr(&net.AddrError{Err: "no suitable address", Addr: strings.TrimSpace(host)})
	}
	return nil, firstErr
}

var errNoDNS = errors.New("no DNS servers configured")
