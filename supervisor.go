package burrow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// ErrNoTunnel is the error a Supervisor's UDP socket returns from a write
// while no tunnel is up. Nothing is queued for the next tunnel.
var ErrNoTunnel = errors.New("burrow: no tunnel")

// Supervisor keeps one configuration connected through a Redialer and
// hands out UDP sockets that last across reconnects. Each new tunnel
// rebinds every open socket to its pushed address, on the socket's port,
// before the connected and address changed events are sent, so a caller
// that re-announces its address on those events is already listening
// there. A read waits through the gap between tunnels; a write in the gap
// fails with ErrNoTunnel. TCP and DialContext stay on the current Tunnel.
// A Supervisor is safe for concurrent use.
type Supervisor struct {
	cfg    Config
	cancel context.CancelFunc
	done   chan struct{}
	events chan Event
	// beforeRebind, set only by tests, runs when a tunnel is up and before
	// its sockets are bound.
	beforeRebind func(*Tunnel)

	evMu sync.Mutex
	lost int

	mu      sync.Mutex
	tunnel  *Tunnel
	local   netip.Addr
	sockets map[*durableUDP]struct{}
	ended   bool
	closed  bool
	err     error
}

// Supervise starts a Supervisor for cfg and returns without waiting for a
// tunnel. It ends when Close is called, ctx ends, or the Redialer returns
// an error retrying cannot fix. cfg must use the network stack, not
// RawPackets.
func Supervise(ctx context.Context, cfg Config) (*Supervisor, error) {
	return supervise(ctx, cfg, nil)
}

func supervise(ctx context.Context, cfg Config, beforeRebind func(*Tunnel)) (*Supervisor, error) {
	if cfg.RawPackets {
		return nil, errors.New("burrow: a Supervisor's sockets need the network stack; RawPackets is set")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	sctx, cancel := context.WithCancel(ctx)
	s := &Supervisor{cfg: cfg, cancel: cancel, done: make(chan struct{}), events: make(chan Event, EventQueue),
		sockets: map[*durableUDP]struct{}{}, beforeRebind: beforeRebind}
	go s.run(ctx, sctx)
	return s, nil
}

func (s *Supervisor) run(parent, ctx context.Context) {
	r := NewRedialer(s.cfg)
	r.onFail = func(err error, wait time.Duration) {
		s.forward(Event{Kind: EventAttemptFailed, Time: time.Now(), Reason: err.Error(), Err: err, Wait: wait})
	}
	var err error
	for {
		tn, nerr := r.Next(ctx)
		if nerr != nil {
			err = nerr
			break
		}
		if s.beforeRebind != nil {
			s.beforeRebind(tn)
		}
		s.up(tn)
		ended := false
		for !ended {
			select {
			case e := <-tn.Events():
				s.forward(e)
			case <-tn.Done():
				ended = true
			case <-ctx.Done():
				// The sockets learn of the end before the tunnel closes under
				// them, so a write it fails can say which end it was.
				s.end(parent, nil)
				_ = tn.Close()
				ended = true
			}
		}
		var wait time.Duration
		if ctx.Err() == nil {
			if _, w, stop := r.after(tn); !stop {
				wait = w
			}
		}
		s.down(tn, wait)
		if ctx.Err() != nil {
			break
		}
	}
	s.end(parent, err)
	s.cancel()
	close(s.done)
}

// end records why the Supervisor ended and ends its sockets: nothing after
// Close, parent's error when that context ended, otherwise err.
func (s *Supervisor) end(parent context.Context, err error) {
	s.mu.Lock()
	switch {
	case s.closed:
		err = nil
	case parent.Err() != nil:
		err = parent.Err()
	}
	s.ended, s.err = true, err
	sockErr := net.ErrClosed
	if err != nil {
		sockErr = fmt.Errorf("burrow: the supervisor ended: %w", err)
	}
	socks := make([]*durableUDP, 0, len(s.sockets))
	for d := range s.sockets {
		socks = append(socks, d)
	}
	s.mu.Unlock()
	for _, d := range socks {
		d.end(sockErr)
	}
}

// up rebinds the sockets to tn, then sends the tunnel's buffered events,
// connected, and address changed when the address differs from the last
// tunnel's. A tunnel that has already ended has its ended event among those
// buffered; that one is sent last.
func (s *Supervisor) up(tn *Tunnel) {
	s.mu.Lock()
	prev := s.local
	s.tunnel, s.local = tn, tn.LocalAddr()
	for _, d := range bindOrder(s.sockets) {
		_ = d.bind(tn)
	}
	s.mu.Unlock()
	ended := s.drain(tn)
	s.forward(Event{Kind: EventConnected, Time: time.Now(), Stage: StageEstablished, Reason: tn.RemoteAddr().String(),
		Remote: tn.RemoteAddr(), Local: tn.LocalAddr()})
	if prev.IsValid() && prev != tn.LocalAddr() {
		s.forward(Event{Kind: EventAddressChanged, Time: time.Now(), Stage: StageEstablished, PrevLocal: prev, Local: tn.LocalAddr()})
	}
	if ended != nil {
		s.forward(*ended)
	}
}

// down unbinds the sockets from an ended tunnel and sends its remaining
// events, then disconnected with the wait before the next attempt.
func (s *Supervisor) down(tn *Tunnel, wait time.Duration) {
	s.mu.Lock()
	s.tunnel = nil
	for d := range s.sockets {
		d.unbind()
	}
	s.mu.Unlock()
	if ended := s.drain(tn); ended != nil {
		s.forward(*ended)
	}
	reason, err := "closed", tn.Err()
	if err != nil {
		reason = err.Error()
	}
	s.forward(Event{Kind: EventDisconnected, Time: time.Now(), Reason: reason, Err: err, Wait: wait})
}

// drain sends tn's buffered events, except its ended event, the last a
// tunnel emits, which it returns for the caller to send.
func (s *Supervisor) drain(tn *Tunnel) *Event {
	for {
		select {
		case e := <-tn.Events():
			if e.Kind == EventEnded {
				return &e
			}
			s.forward(e)
		default:
			return nil
		}
	}
}

// forward delivers e without blocking. A full queue drops it, and the next
// delivered event's Lost counts it, with any the tunnel had counted.
func (s *Supervisor) forward(e Event) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	e.Lost += s.lost
	select {
	case s.events <- e:
		s.lost = 0
	default:
		s.lost = e.Lost + 1
	}
}

// Events returns the Supervisor's events: every tunnel's own, and
// connected, disconnected, address changed and attempt failed. The channel holds
// EventQueue events and drops when full, as Tunnel.Events does. It is
// never closed: watch Done for the end.
func (s *Supervisor) Events() <-chan Event { return s.events }

// Done is closed when the Supervisor has ended, its last tunnel is closed
// and its sockets have been woken.
func (s *Supervisor) Done() <-chan struct{} { return s.done }

// Err says why the Supervisor ended: nil after Close, ctx's error when the
// context ended, otherwise the Redialer's error.
func (s *Supervisor) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close ends the Supervisor, closing its tunnel, and waits for Done. It is
// safe to call more than once.
func (s *Supervisor) Close() error {
	s.mu.Lock()
	if !s.ended {
		s.closed = true
	}
	s.mu.Unlock()
	s.cancel()
	<-s.done
	return nil
}

// Tunnel returns the current tunnel, or nil between tunnels. Its Events
// channel belongs to the Supervisor: an event a caller takes there is
// missing from Supervisor.Events, and no Lost counts it.
func (s *Supervisor) Tunnel() *Tunnel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunnel
}

// LocalAddr is the current tunnel's pushed address, or the last one
// between tunnels.
func (s *Supervisor) LocalAddr() netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.local
}

// ListenUDP opens a UDP socket on port that each tunnel binds at its
// pushed address. Port 0 takes a port at the first bind and keeps it.
// Reads wait between tunnels; a datagram that reached a tunnel's socket
// but was not read before that tunnel ended is lost. A read can still end
// early on a live tunnel with the socket's own error: a zero-length buffer,
// or a bind refused because the caller's own socket on the tunnel holds
// the port.
func (s *Supervisor) ListenUDP(port uint16) (net.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		if s.err == nil {
			return nil, net.ErrClosed
		}
		return nil, fmt.Errorf("burrow: the supervisor ended: %w", s.err)
	}
	if port != 0 {
		for d := range s.sockets {
			if d.boundPort() == port {
				return nil, fmt.Errorf("burrow: port %d is already open on this supervisor", port)
			}
		}
	}
	d := &durableUDP{s: s, port: port, wake: make(chan struct{})}
	if s.tunnel != nil {
		if err := d.bind(s.tunnel); err != nil {
			return nil, err
		}
	}
	s.sockets[d] = struct{}{}
	return d, nil
}

// bindOrder lists the sockets with a known port first, so a port-0
// socket's new port cannot take one another socket will ask for.
func bindOrder(socks map[*durableUDP]struct{}) []*durableUDP {
	out := make([]*durableUDP, 0, len(socks))
	for d := range socks {
		out = append(out, d)
	}
	slices.SortStableFunc(out, func(a, b *durableUDP) int {
		az, bz := a.boundPort() == 0, b.boundPort() == 0
		switch {
		case az == bz:
			return 0
		case bz:
			return -1
		}
		return 1
	})
	return out
}

func (s *Supervisor) remove(d *durableUDP) {
	s.mu.Lock()
	delete(s.sockets, d)
	s.mu.Unlock()
}

// durableUDP is a Supervisor's UDP socket. Its tunnel socket is replaced
// on every new tunnel.
type durableUDP struct {
	s *Supervisor

	mu      sync.Mutex
	port    uint16 // requested, then bound
	cur     net.PacketConn
	tending <-chan struct{} // cur's tunnel is ending
	local   netip.AddrPort
	gen     uint64        // counts binds and unbinds
	wake    chan struct{} // closed and replaced on any change
	rdl     time.Time
	wdl     time.Time
	shut    bool
	err     error // the Supervisor's end
	// bindErr is a failed bind on a live tunnel; it holds until that
	// tunnel ends (bindEnding).
	bindErr    error
	bindEnding <-chan struct{}
}

// changed wakes waiters; with mu held.
func (d *durableUDP) changed(binding bool) {
	close(d.wake)
	d.wake = make(chan struct{})
	if binding {
		d.gen++
	}
}

func (d *durableUDP) boundPort() uint16 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.port
}

func closedCh(c <-chan struct{}) bool {
	if c == nil {
		return false
	}
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// bind binds d on tn. A failure on a tunnel that is ending leaves d
// unbound for the next tunnel and is not an error; on a live tunnel the
// error is returned and holds until that tunnel ends.
func (d *durableUDP) bind(tn *Tunnel) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shut || d.err != nil {
		return nil
	}
	d.bindErr, d.bindEnding = nil, nil
	pc, err := tn.ListenUDP(netip.AddrPortFrom(tn.LocalAddr(), d.port))
	if err != nil {
		d.changed(true)
		if closedCh(tn.ending) {
			return nil
		}
		d.bindErr, d.bindEnding = fmt.Errorf("burrow: binding UDP port %d: %w", d.port, err), tn.ending
		return d.bindErr
	}
	local, _ := netip.ParseAddrPort(pc.LocalAddr().String())
	d.port = local.Port()
	if !d.rdl.IsZero() {
		_ = pc.SetReadDeadline(d.rdl)
	}
	if !d.wdl.IsZero() {
		_ = pc.SetWriteDeadline(d.wdl)
	}
	d.cur, d.tending, d.local = pc, tn.ending, local
	d.changed(true)
	return nil
}

func (d *durableUDP) unbind() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bindErr, d.bindEnding = nil, nil
	if d.cur != nil {
		_ = d.cur.Close()
		d.cur, d.tending = nil, nil
	}
	d.changed(true)
}

// end records the Supervisor's end. A tunnel still up is closed after it,
// which ends a call in progress, and then unbinds d.
func (d *durableUDP) end(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err == nil {
		d.err = err
	}
	d.changed(true)
}

// over is the error every later read and write returns once d is closed or
// its Supervisor has ended; with mu held.
func (d *durableUDP) over(op string) error {
	switch {
	case d.shut:
		return d.opErr(op, net.ErrClosed)
	case d.err != nil:
		return d.opErr(op, d.err)
	}
	return nil
}

// state is what a read or write acts on, or the error that stops it.
func (d *durableUDP) state(op string) (cur net.PacketConn, tending <-chan struct{}, wake chan struct{}, gen uint64, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.over(op); err != nil {
		return nil, nil, nil, 0, err
	}
	if d.cur == nil && d.bindErr != nil && !closedCh(d.bindEnding) {
		return nil, nil, nil, 0, d.opErr(op, d.bindErr)
	}
	return d.cur, d.tending, d.wake, d.gen, nil
}

// gone reports whether cur's tunnel is ending or d's binding has moved on
// since gen: an error from cur is then the tunnel's end.
func (d *durableUDP) gone(tending <-chan struct{}, gen uint64) bool {
	d.mu.Lock()
	moved := d.gen != gen
	d.mu.Unlock()
	return moved || closedCh(tending)
}

func (d *durableUDP) opErr(op string, err error) error {
	return &net.OpError{Op: op, Net: "udp", Err: err}
}

// wait blocks until wake closes or the read deadline passes.
func (d *durableUDP) wait(wake chan struct{}) error {
	d.mu.Lock()
	dl := d.rdl
	d.mu.Unlock()
	if dl.IsZero() {
		<-wake
		return nil
	}
	left := time.Until(dl)
	if left <= 0 {
		return d.opErr("read", os.ErrDeadlineExceeded)
	}
	t := time.NewTimer(left)
	defer t.Stop()
	select {
	case <-wake:
		return nil
	case <-t.C:
		return d.opErr("read", os.ErrDeadlineExceeded)
	}
}

func (d *durableUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		cur, tending, wake, gen, err := d.state("read")
		if err != nil {
			return 0, nil, err
		}
		if cur == nil {
			if err := d.wait(wake); err != nil {
				return 0, nil, err
			}
			continue
		}
		n, addr, err := cur.ReadFrom(b)
		if err == nil {
			return n, addr, nil
		}
		if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
			return n, addr, err
		}
		if !d.gone(tending, gen) {
			return n, addr, err
		}
		// The tunnel's end: wait for the next binding, a close or the end.
		d.mu.Lock()
		same, wake := d.gen == gen, d.wake
		d.mu.Unlock()
		if same {
			if err := d.wait(wake); err != nil {
				return 0, nil, err
			}
		}
	}
}

func (d *durableUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	switch ua, ok := addr.(*net.UDPAddr); {
	case !ok:
		return 0, d.opErr("write", fmt.Errorf("burrow: %T is not a *net.UDPAddr", addr))
	case ua == nil:
		return 0, d.opErr("write", errors.New("burrow: a nil *net.UDPAddr"))
	case len(ua.IP) != net.IPv4len && len(ua.IP) != net.IPv6len:
		return 0, d.opErr("write", fmt.Errorf("burrow: %v is not an IPv4 or IPv6 address", ua.IP))
	}
	cur, tending, _, gen, err := d.state("write")
	if err != nil {
		return 0, err
	}
	if cur == nil {
		return 0, d.opErr("write", ErrNoTunnel)
	}
	n, err := cur.WriteTo(b, addr)
	if err == nil {
		return n, nil
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return n, err
	}
	// A close or the Supervisor's end fails a write in progress too, and is
	// what the next write would report.
	d.mu.Lock()
	over := d.over("write")
	d.mu.Unlock()
	if over != nil {
		return 0, over
	}
	if d.gone(tending, gen) {
		return 0, d.opErr("write", ErrNoTunnel)
	}
	return n, err
}

func (d *durableUDP) Close() error {
	d.mu.Lock()
	if d.shut {
		d.mu.Unlock()
		return nil
	}
	d.shut = true
	if d.cur != nil {
		_ = d.cur.Close()
		d.cur, d.tending = nil, nil
	}
	d.changed(true)
	d.mu.Unlock()
	d.s.remove(d)
	return nil
}

func (d *durableUDP) LocalAddr() net.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.local.IsValid() {
		return net.UDPAddrFromAddrPort(d.local)
	}
	return &net.UDPAddr{Port: int(d.port)}
}

func (d *durableUDP) SetDeadline(t time.Time) error {
	_ = d.SetReadDeadline(t)
	return d.SetWriteDeadline(t)
}

func (d *durableUDP) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rdl = t
	if d.cur != nil {
		_ = d.cur.SetReadDeadline(t)
	}
	d.changed(false)
	return nil
}

func (d *durableUDP) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wdl = t
	if d.cur != nil {
		_ = d.cur.SetWriteDeadline(t)
	}
	return nil
}
