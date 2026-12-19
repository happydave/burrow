package burrow

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/happydave/burrow/internal/fakeserver"
)

var (
	serverSide = netip.MustParseAddrPort("10.88.0.1:9")
	udpServer  = net.UDPAddrFromAddrPort(serverSide)
	firstLocal = netip.MustParseAddr("10.88.0.4")
)

// pushWith is the fake server's push with local as the client's address.
func pushWith(local string) string {
	return strings.Replace(fakeserver.Push, "ifconfig 10.88.0.4 ", "ifconfig "+local+" ", 1)
}

func startSupervisor(t *testing.T, srv *fakeserver.Server, retry time.Duration, hook func(*Tunnel)) (*Supervisor, Config) {
	t.Helper()
	cfg := walkConfig(srv, srv.Addr())
	cfg.PushTimeout = 5 * time.Second
	cfg.ConnectRetry = retry
	s, err := supervise(context.Background(), cfg, hook)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, cfg
}

// awaitEvent reads s's events until one of kind arrives.
func awaitEvent(t *testing.T, s *Supervisor, kind EventKind) Event {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case e := <-s.Events():
			if e.Kind == kind {
				return e
			}
		case <-timer.C:
			t.Fatalf("no %q event within 10 s", kind)
		}
	}
}

type readResult struct {
	data string
	from net.Addr
	err  error
}

// readOnce starts one read of pc; closing pc releases it.
func readOnce(pc net.PacketConn) <-chan readResult {
	out := make(chan readResult, 1)
	go func() {
		buf := make([]byte, 2048)
		n, from, err := pc.ReadFrom(buf)
		out <- readResult{string(buf[:n]), from, err}
	}()
	return out
}

func await(t *testing.T, r <-chan readResult, within time.Duration, what string) readResult {
	t.Helper()
	select {
	case res := <-r:
		return res
	case <-time.After(within):
		t.Fatalf("%s: no read result within %v", what, within)
	}
	return readResult{}
}

func listen(t *testing.T, s *Supervisor, port uint16) net.PacketConn {
	t.Helper()
	pc, err := s.ListenUDP(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func send(t *testing.T, srv *fakeserver.Server, to netip.AddrPort, msg string) {
	t.Helper()
	if !srv.SendUDP(serverSide, to, []byte(msg)) {
		t.Fatalf("the fake server could not send %q", msg)
	}
}

func restart(t *testing.T, s *Supervisor, srv *fakeserver.Server) {
	t.Helper()
	if !srv.Message(0, "RESTART") {
		t.Fatal("the fake server could not send RESTART")
	}
	awaitEvent(t, s, EventDisconnected)
}

func TestSupervisorSocketSurvivesARestart(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, cfg := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000) // before the first tunnel
	awaitEvent(t, s, EventConnected)
	to := netip.AddrPortFrom(firstLocal, 5000)
	send(t, srv, to, "one")
	if res := await(t, readOnce(pc), 10*time.Second, "the first datagram"); res.err != nil || res.data != "one" || res.from.String() != serverSide.String() {
		t.Fatalf("first read %+v, want %q from %v", res, "one", serverSide)
	}
	blocked := readOnce(pc)
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected)
	send(t, srv, to, "two")
	if res := await(t, blocked, 10*time.Second, "the read across the restart"); res.err != nil || res.data != "two" {
		t.Fatalf("read across the restart %+v, want %q", res, "two")
	}
	for {
		select {
		case e := <-s.Events():
			if e.Kind == EventAddressChanged {
				t.Fatalf("address changed %v -> %v on a restart with the same address", e.PrevLocal, e.Local)
			}
			continue
		default:
		}
		break
	}
	rs, err := cfg.AdmissionStore.Records(t.Context(), "127.0.0.1")
	if err != nil || len(rs) != 2 {
		t.Fatalf("admission records %+v, %v; want both connects recorded", rs, err)
	}
}

func TestSupervisorAddressChange(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Pushes: []string{pushWith("10.88.0.4"), pushWith("10.88.0.6")}})
	var tunnels atomic.Int32
	var sock atomic.Pointer[durableUDP]
	var freed atomic.Pointer[time.Time]
	// The test holds the socket's lock for 200 ms as the second tunnel comes
	// up. The rebind needs that lock, so events sent after the rebind are no
	// older than its release.
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, func(*Tunnel) {
		if tunnels.Add(1) != 2 {
			return
		}
		d := sock.Load()
		d.mu.Lock()
		go func() {
			time.Sleep(200 * time.Millisecond)
			now := time.Now()
			freed.Store(&now)
			d.mu.Unlock()
		}()
	})
	pc := listen(t, s, 5000)
	sock.Store(pc.(*durableUDP))
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	up := awaitEvent(t, s, EventConnected)
	e := awaitEvent(t, s, EventAddressChanged)
	for _, ev := range []Event{up, e} {
		if at := freed.Load(); at == nil || ev.Time.Before(*at) {
			t.Fatalf("%s was sent before the socket was rebound", ev.Kind)
		}
	}
	second := netip.MustParseAddr("10.88.0.6")
	send(t, srv, netip.AddrPortFrom(second, 5000), "moved")
	if e.PrevLocal != firstLocal || e.Local != second {
		t.Fatalf("address changed %v -> %v, want %v -> %v", e.PrevLocal, e.Local, firstLocal, second)
	}
	if res := await(t, readOnce(pc), 3*time.Second, "the datagram sent on address changed"); res.err != nil || res.data != "moved" {
		t.Fatalf("read %+v, want %q", res, "moved")
	}
	if got := pc.LocalAddr().String(); got != "10.88.0.6:5000" {
		t.Fatalf("socket address %s, want 10.88.0.6:5000", got)
	}
	if s.LocalAddr() != second {
		t.Fatalf("supervisor address %v, want %v", s.LocalAddr(), second)
	}
}

func TestSupervisorWriteInTheGap(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 2*time.Second, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	// A deadline that has passed does not hide that there is no tunnel.
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := pc.WriteTo([]byte("late"), udpServer); !errors.Is(err, ErrNoTunnel) {
		t.Fatalf("write in the gap past its deadline: %v, want ErrNoTunnel", err)
	}
	_ = pc.SetWriteDeadline(time.Time{})
	start := time.Now()
	_, err := pc.WriteTo([]byte("lost"), net.UDPAddrFromAddrPort(serverSide))
	if !errors.Is(err, ErrNoTunnel) {
		t.Fatalf("write in the gap: %v, want ErrNoTunnel", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the write in the gap took %v; it must fail at once", d)
	}
	awaitEvent(t, s, EventConnected)
	if n, err := pc.WriteTo([]byte("sent"), net.UDPAddrFromAddrPort(serverSide)); err != nil || n != 4 {
		t.Fatalf("write after the reconnect: %d, %v", n, err)
	}
}

func timedOut(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

func TestSupervisorDeadlineCarriesToTheNextTunnel(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	// The reconnect comes well inside 1.5 s, so the next tunnel's socket
	// holds the deadline, not the gap.
	_ = pc.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	start := time.Now()
	r := readOnce(pc)
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the reconnect took %v; the check needs it inside the deadline", d)
	}
	res := await(t, r, 6*time.Second, "the read with a deadline across the restart")
	if d := time.Since(start); !timedOut(res.err) || d < 1500*time.Millisecond || d > 3500*time.Millisecond {
		t.Fatalf("read returned %v after %v, want a timeout between 1.5 s and 3.5 s", res.err, d)
	}
}

func TestSupervisorDeadlineWakesAReaderInTheGap(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 3*time.Second, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	r := readOnce(pc)
	time.Sleep(50 * time.Millisecond)
	_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	wantDeadline(t, "a read waiting in the gap", "read", await(t, r, time.Second, "the waiting read after a new deadline").err)
	wantDeadline(t, "a new read in the gap", "read", await(t, readOnce(pc), time.Second, "the read after its deadline").err)
}

func TestSupervisorSocketCloseInTheGap(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, time.Second, nil)
	pc, err := s.ListenUDP(5000)
	if err != nil {
		t.Fatal(err)
	}
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	r := readOnce(pc)
	time.Sleep(50 * time.Millisecond)
	_ = pc.Close()
	if res := await(t, r, time.Second, "the read after Close"); !errors.Is(res.err, net.ErrClosed) {
		t.Fatalf("read after Close: %v, want net.ErrClosed", res.err)
	}
	listen(t, s, 5000) // the port is free again
}

func TestSupervisorEnds(t *testing.T) {
	t.Run("halt", func(t *testing.T) {
		srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
		s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
		pc := listen(t, s, 5000)
		awaitEvent(t, s, EventConnected)
		r := readOnce(pc)
		if !srv.Message(0, "HALT") {
			t.Fatal("the fake server could not send HALT")
		}
		select {
		case <-s.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the supervisor did not end on HALT")
		}
		if !errors.Is(s.Err(), KindHalted) {
			t.Fatalf("Err %v, want halted", s.Err())
		}
		if res := await(t, r, time.Second, "the read at the end"); !errors.Is(res.err, KindHalted) {
			t.Fatalf("read at the end: %v, want halted", res.err)
		}
		if _, err := s.ListenUDP(5001); !errors.Is(err, KindHalted) {
			t.Fatalf("ListenUDP after the end: %v, want halted", err)
		}
	})
	t.Run("close", func(t *testing.T) {
		srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
		s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
		pc := listen(t, s, 5000)
		awaitEvent(t, s, EventConnected)
		r := readOnce(pc)
		_ = s.Close()
		if s.Err() != nil {
			t.Fatalf("Err after Close: %v", s.Err())
		}
		awaitEvent(t, s, EventEnded)
		awaitEvent(t, s, EventDisconnected)
		if res := await(t, r, time.Second, "the read at Close"); !errors.Is(res.err, net.ErrClosed) {
			t.Fatalf("read at Close: %v, want net.ErrClosed", res.err)
		}
		if _, err := s.ListenUDP(5001); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ListenUDP after Close: %v, want net.ErrClosed", err)
		}
	})
	t.Run("close in the gap", func(t *testing.T) {
		srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
		s, _ := startSupervisor(t, srv, 3*time.Second, nil)
		awaitEvent(t, s, EventConnected)
		restart(t, s, srv)
		_ = s.Close()
		if s.Err() != nil {
			t.Fatalf("Err after a Close in the gap: %v, want nil", s.Err())
		}
	})
	t.Run("context", func(t *testing.T) {
		srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
		cfg := walkConfig(srv, srv.Addr())
		ctx, cancel := context.WithCancel(context.Background())
		s, err := Supervise(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		awaitEvent(t, s, EventConnected)
		cancel()
		select {
		case <-s.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the supervisor did not end with its context")
		}
		var e *Error
		if !errors.Is(s.Err(), context.Canceled) || errors.As(s.Err(), &e) {
			t.Fatalf("Err %v, want the context's own error", s.Err())
		}
	})
}

func TestSupervisorPortZeroKeepsItsPort(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 0)
	awaitEvent(t, s, EventConnected)
	first, _ := netip.ParseAddrPort(pc.LocalAddr().String())
	if first.Port() == 0 {
		t.Fatalf("socket address %v after the first bind", first)
	}
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected)
	if second, _ := netip.ParseAddrPort(pc.LocalAddr().String()); second != first {
		t.Fatalf("socket address %v after the reconnect, want %v", second, first)
	}
}

func TestSupervisorRefusals(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	cfg := walkConfig(srv, srv.Addr())
	cfg.RawPackets = true
	if _, err := Supervise(context.Background(), cfg); err == nil {
		t.Fatal("Supervise accepted RawPackets")
	}
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	listen(t, s, 5000)
	if _, err := s.ListenUDP(5000); err == nil {
		t.Fatal("a second socket on port 5000 was opened")
	}
}

func TestSupervisorForwardsTheTunnelsEvents(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	var before []EventKind
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case e := <-s.Events():
			if e.Kind != EventConnected {
				before = append(before, e.Kind)
				continue
			}
			if e.Local != firstLocal {
				t.Fatalf("connected carries %v, want %v", e.Local, firstLocal)
			}
			for _, k := range before {
				if k == EventStageCompleted {
					return
				}
			}
			t.Fatalf("events before connected %q, want the tunnel's stage events", before)
		case <-timer.C:
			t.Fatal("no connected event within 10 s")
		}
	}
}

// fakePacketConn is a net.PacketConn whose calls the test controls.
type fakePacketConn struct {
	read  func() (string, error)
	write func() error
	once  sync.Once
	gone  chan struct{}
}

func newFake() *fakePacketConn { return &fakePacketConn{gone: make(chan struct{})} }

func (f *fakePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	s, err := f.read()
	return copy(b, s), net.UDPAddrFromAddrPort(serverSide), err
}
func (f *fakePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), f.write() }
func (f *fakePacketConn) Close() error                              { f.once.Do(func() { close(f.gone) }); return nil }
func (f *fakePacketConn) LocalAddr() net.Addr                       { return &net.UDPAddr{} }
func (f *fakePacketConn) SetDeadline(time.Time) error               { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error           { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error          { return nil }

// setConn binds d to pc as a new tunnel would, and returns the channel
// that marks that tunnel as ending.
func setConn(d *durableUDP, pc net.PacketConn) chan struct{} {
	ending := make(chan struct{})
	d.mu.Lock()
	d.cur, d.tending = pc, ending
	d.changed(true)
	d.mu.Unlock()
	return ending
}

func TestDurableSocketRules(t *testing.T) {
	newSocket := func() *durableUDP {
		return &durableUDP{s: &Supervisor{sockets: map[*durableUDP]struct{}{}}, wake: make(chan struct{})}
	}
	t.Run("a write racing an unbind", func(t *testing.T) {
		d := newSocket()
		fc := newFake()
		entered, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		t.Cleanup(unblock)
		fc.write = func() error { close(entered); <-release; return net.ErrClosed }
		setConn(d, fc)
		out := make(chan error, 1)
		go func() { _, err := d.WriteTo([]byte("x"), udpServer); out <- err }()
		<-entered
		d.unbind()
		unblock()
		if err := <-out; !errors.Is(err, ErrNoTunnel) {
			t.Fatalf("write racing an unbind: %v, want ErrNoTunnel", err)
		}
	})
	t.Run("a write failed by a close or the Supervisor's end says so", func(t *testing.T) {
		halted := &Error{Stage: StageEstablished, Kind: KindHalted}
		for _, c := range []struct {
			name string
			act  func(*durableUDP)
			want error
		}{
			{"close", func(d *durableUDP) { _ = d.Close() }, net.ErrClosed},
			{"end", func(d *durableUDP) { d.end(halted) }, halted},
		} {
			d := newSocket()
			fc := newFake()
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			fc.write = func() error { close(entered); <-release; return errors.New("endpoint is closed for send") }
			close(setConn(d, fc))
			out := make(chan error, 1)
			go func() { _, err := d.WriteTo([]byte("x"), udpServer); out <- err }()
			<-entered
			c.act(d)
			unblock()
			if err := <-out; !errors.Is(err, c.want) || errors.Is(err, ErrNoTunnel) {
				t.Errorf("%s: the write gave %v, want %v", c.name, err, c.want)
			}
		}
	})
	t.Run("a timeout on an ending tunnel is still a timeout", func(t *testing.T) {
		d := newSocket()
		fc := newFake()
		fc.read = func() (string, error) { return "", &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded} }
		fc.write = func() error { return &net.OpError{Op: "write", Err: os.ErrDeadlineExceeded} }
		close(setConn(d, fc))
		if res := await(t, readOnce(d), time.Second, "the timed-out read"); !errors.Is(res.err, os.ErrDeadlineExceeded) {
			t.Errorf("read: %v, want a timeout", res.err)
		}
		if _, err := d.WriteTo([]byte("x"), udpServer); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("write: %v, want a timeout", err)
		}
	})
	t.Run("an ending tunnel's read error waits for the next bind", func(t *testing.T) {
		d := newSocket()
		dead := newFake()
		dead.read = func() (string, error) { return "", errors.New("the stack is closed") }
		close(setConn(d, dead))
		r := readOnce(d)
		select {
		case res := <-r:
			t.Fatalf("the read returned %+v while its tunnel was gone", res)
		case <-time.After(100 * time.Millisecond):
		}
		live := newFake()
		live.read = func() (string, error) { return "after", nil }
		setConn(d, live)
		if res := await(t, r, time.Second, "the read after the rebind"); res.err != nil || res.data != "after" {
			t.Fatalf("read %+v, want %q", res, "after")
		}
	})
	t.Run("a live tunnel's read error is returned", func(t *testing.T) {
		d := newSocket()
		fc := newFake()
		bad := errors.New("bad buffer")
		fc.read = func() (string, error) { return "", bad }
		setConn(d, fc)
		if res := await(t, readOnce(d), time.Second, "the read on a live tunnel"); !errors.Is(res.err, bad) {
			t.Fatalf("read %+v, want the socket's own error", res)
		}
	})
	t.Run("a write as its tunnel ends gives ErrNoTunnel", func(t *testing.T) {
		d := newSocket()
		fc := newFake()
		fc.write = func() error { return errors.New("no route to host") }
		close(setConn(d, fc))
		if _, err := d.WriteTo([]byte("x"), udpServer); !errors.Is(err, ErrNoTunnel) {
			t.Fatalf("write as the tunnel ends: %v, want ErrNoTunnel", err)
		}
	})
	t.Run("addresses that are not UDP are refused", func(t *testing.T) {
		d := newSocket()
		fc := newFake()
		fc.write = func() error { return nil }
		setConn(d, fc) // a write that reached the socket would succeed
		for _, a := range []net.Addr{&net.IPAddr{IP: net.IPv4(10, 88, 0, 1)}, nil, (*net.UDPAddr)(nil),
			&net.UDPAddr{Port: 9}, &net.UDPAddr{IP: net.IP{10, 88, 0, 1, 0}, Port: 9}} {
			if _, err := d.WriteTo([]byte("x"), a); err == nil {
				t.Errorf("WriteTo %#v succeeded", a)
			}
		}
	})
	t.Run("a timeout is returned", func(t *testing.T) {
		d := newSocket()
		fc := newFake()
		fc.read = func() (string, error) { return "", &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded} }
		setConn(d, fc)
		if res := await(t, readOnce(d), time.Second, "the timed-out read"); !timedOut(res.err) {
			t.Fatalf("read %+v, want a timeout", res)
		}
	})
}

func TestSupervisorCountsDroppedEvents(t *testing.T) {
	s := &Supervisor{events: make(chan Event, 1)}
	s.forward(Event{Kind: EventCounters})
	s.forward(Event{Kind: EventCounters})          // dropped
	s.forward(Event{Kind: EventCounters, Lost: 5}) // dropped, with the tunnel's 5
	<-s.events
	s.forward(Event{Kind: EventConnected})
	if e := <-s.events; e.Kind != EventConnected || e.Lost != 7 {
		t.Fatalf("got %s with Lost %d, want connected with 7 (two dropped, five the tunnel lost)", e.Kind, e.Lost)
	}
}

// TestDurableSocketUnderConcurrentRebinds drives readers, writers and
// deadline changes against repeated binds and unbinds, then Close, which
// must end every one of them.
func TestDurableSocketUnderConcurrentRebinds(t *testing.T) {
	d := &durableUDP{s: &Supervisor{sockets: map[*durableUDP]struct{}{}}, wake: make(chan struct{})}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			buf := make([]byte, 16)
			for {
				if _, _, err := d.ReadFrom(buf); errors.Is(err, net.ErrClosed) {
					return
				}
			}
		})
		wg.Go(func() {
			for {
				if _, err := d.WriteTo([]byte("x"), udpServer); errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Go(func() {
		for {
			_ = d.SetReadDeadline(time.Now().Add(time.Millisecond))
			if _, err := d.WriteTo(nil, udpServer); errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	var calls atomic.Int64
	// Every other call fails, so reads and writes also take the path that
	// asks whether the binding has moved.
	flaky := func() error {
		if calls.Add(1)%2 == 0 {
			return errors.New("transient")
		}
		return nil
	}
	for range 200 {
		fc := newFake()
		fc.read = func() (string, error) { return "x", flaky() }
		fc.write = flaky
		setConn(d, fc)
		d.unbind()
	}
	_ = d.Close()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("readers or writers still running 5 s after Close")
	}
}

// TestSupervisorSocketSurvivesATunnelThatDiesBeforeTheRebind: the second
// tunnel ends before its sockets are bound; the third must serve them.
func TestSupervisorSocketSurvivesATunnelThatDiesBeforeTheRebind(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	var tunnels atomic.Int32
	var ended atomic.Bool
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, func(tn *Tunnel) {
		if tunnels.Add(1) == 2 {
			srv.Message(0, "RESTART")
			// Done closes after the stack is torn down, so the rebind
			// below certainly fails.
			select {
			case <-tn.Done():
				ended.Store(true)
			case <-time.After(5 * time.Second):
			}
		}
	})
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected) // the second tunnel, already ended
	if !ended.Load() {
		t.Fatal("the second tunnel did not end before its rebind; the test did not reach its path")
	}
	awaitEvent(t, s, EventDisconnected)
	awaitEvent(t, s, EventConnected)
	send(t, srv, netip.AddrPortFrom(firstLocal, 5000), "third")
	if res := await(t, readOnce(pc), 5*time.Second, "the read on the third tunnel"); res.err != nil || res.data != "third" {
		t.Fatalf("read %+v, want %q", res, "third")
	}
}

func TestSupervisorWritesAcrossStackCloses(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	stop := make(chan struct{})
	var mu sync.Mutex
	var odd []error
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := pc.WriteTo([]byte("w"), udpServer); err != nil && !errors.Is(err, ErrNoTunnel) {
					mu.Lock()
					odd = append(odd, err)
					mu.Unlock()
				}
			}
		})
	}
	for range 5 {
		restart(t, s, srv)
		awaitEvent(t, s, EventConnected)
	}
	close(stop)
	wg.Wait()
	if len(odd) > 0 {
		t.Fatalf("%d writes failed other than with ErrNoTunnel, the first: %v", len(odd), odd[0])
	}
}

// TestSupervisorManyWritersAcrossRestarts is the heavier shape of the
// writes-across-stack-closes test: 16 writers through 10 restarts.
func TestSupervisorManyWritersAcrossRestarts(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var odd atomic.Int64
	for range 16 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := pc.WriteTo([]byte("w"), udpServer); err != nil && !errors.Is(err, ErrNoTunnel) {
					odd.Add(1)
				}
			}
		})
	}
	for range 10 {
		restart(t, s, srv)
		awaitEvent(t, s, EventConnected)
	}
	close(stop)
	wg.Wait()
	if n := odd.Load(); n > 0 {
		t.Fatalf("%d writes failed other than with ErrNoTunnel", n)
	}
}

func TestSupervisorZeroLengthRead(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	send(t, srv, netip.AddrPortFrom(firstLocal, 5000), "queued")
	time.Sleep(100 * time.Millisecond)
	out := make(chan error, 1)
	go func() { _, _, err := pc.ReadFrom(nil); out <- err }()
	select {
	case err := <-out:
		if err == nil || timedOut(err) || errors.Is(err, net.ErrClosed) {
			t.Fatalf("a zero-length read returned %v, want the socket's own error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("a zero-length read on a live tunnel did not return within 1 s")
	}
}

func TestSupervisorListenUDP(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	early := listen(t, s, 0)
	awaitEvent(t, s, EventConnected)

	// While a tunnel is up, a socket binds at once and delivers.
	up := listen(t, s, 5001)
	send(t, srv, netip.AddrPortFrom(firstLocal, 5001), "up")
	if res := await(t, readOnce(up), 5*time.Second, "the socket opened while up"); res.err != nil || res.data != "up" {
		t.Fatalf("read %+v, want %q", res, "up")
	}

	// A port the caller holds on the tunnel itself is refused at once.
	held, err := s.Tunnel().ListenUDP(netip.AddrPortFrom(firstLocal, 5002))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if _, err := s.ListenUDP(5002); err == nil {
		t.Fatal("ListenUDP on a port the tunnel already holds succeeded")
	}

	// Both the explicit-port and the port-0 socket serve after a restart.
	port0, _ := netip.ParseAddrPort(early.LocalAddr().String())
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected)
	for _, c := range []struct {
		pc   net.PacketConn
		port uint16
	}{{up, 5001}, {early, port0.Port()}} {
		send(t, srv, netip.AddrPortFrom(firstLocal, c.port), "again")
		if res := await(t, readOnce(c.pc), 5*time.Second, "a read after the restart"); res.err != nil || res.data != "again" {
			t.Fatalf("port %d after the restart: %+v", c.port, res)
		}
	}
}

func TestSupervisorWriteDeadlineCarries(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Second))
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected)
	if _, err := pc.WriteTo([]byte("late"), udpServer); !timedOut(err) {
		t.Fatalf("write past its deadline on the new tunnel: %v, want a timeout", err)
	}
}

func TestBindOrderPutsKnownPortsFirst(t *testing.T) {
	socks := map[*durableUDP]struct{}{}
	for _, p := range []uint16{0, 5000, 0, 6000} {
		socks[&durableUDP{port: p, wake: make(chan struct{})}] = struct{}{}
	}
	// Map order varies between calls, so an unsorted order fails one of
	// these almost surely.
	for range 20 {
		order := bindOrder(socks)
		for i, d := range order {
			if (i < 2) != (d.port != 0) {
				t.Fatalf("bind order %v, want the two known ports first", order)
			}
		}
	}
}

func TestSupervisorEventFields(t *testing.T) {
	t.Run("connected and disconnected", func(t *testing.T) {
		srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
		s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
		e := awaitEvent(t, s, EventConnected)
		if want := netip.MustParseAddrPort(srv.Addr()); e.Remote != want {
			t.Fatalf("connected Remote %v, want %v", e.Remote, want)
		}
		if !srv.Message(0, "RESTART") {
			t.Fatal("the fake server could not send RESTART")
		}
		if e := awaitEvent(t, s, EventDisconnected); !errors.Is(e.Err, KindClosedByServer) {
			t.Fatalf("disconnected Err %v, want closed by server", e.Err)
		} else if e.Wait != 20*time.Millisecond {
			t.Fatalf("disconnected Wait %v, want the 20ms retry after a short tunnel", e.Wait)
		}
	})
	t.Run("attempt failed", func(t *testing.T) {
		silent := listenSilent(t, "127.0.0.1:0")
		srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
		cfg := walkConfig(srv, silent.addr())
		cfg.ConnectRetry = 50 * time.Millisecond
		s, err := Supervise(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		e := awaitEvent(t, s, EventAttemptFailed)
		if !errors.Is(e.Err, KindUnreachable) || e.Wait != 50*time.Millisecond {
			t.Fatalf("attempt failed with Err %v and Wait %v, want unreachable and 50ms", e.Err, e.Wait)
		}
	})
}

func TestSupervisorLeavesNoGoroutines(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	r := readOnce(pc)
	_ = s.Close()
	await(t, r, time.Second, "the read at Close")
	deadline := time.Now().Add(2 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		left := ""
		for _, f := range []string{"burrow.(*Supervisor)", "burrow.(*durableUDP)", "burrow.(*Tunnel).watch"} {
			if strings.Contains(stacks, f) {
				left = f
			}
		}
		if left == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a %s goroutine is still running 2 s after Close", left)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSupervisorWriteAtTheEnd closes a Supervisor, or ends its context,
// under writers on a live tunnel.
func TestSupervisorWriteAtTheEnd(t *testing.T) {
	const rounds, writers = 10, 4
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	for _, c := range []struct {
		name string
		end  func(s *Supervisor, cancel context.CancelFunc)
		want error
	}{
		{"close", func(s *Supervisor, _ context.CancelFunc) { _ = s.Close() }, net.ErrClosed},
		{"context", func(_ *Supervisor, cancel context.CancelFunc) { cancel() }, context.Canceled},
	} {
		t.Run(c.name, func(t *testing.T) {
			wrong := 0
			for range rounds {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cfg := walkConfig(srv, srv.Addr())
				cfg.PushTimeout = 5 * time.Second
				cfg.ConnectRetry = 20 * time.Millisecond
				s, err := Supervise(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				pc := listen(t, s, 5000)
				awaitEvent(t, s, EventConnected)
				errs := make(chan error, writers)
				for range writers {
					go func() {
						for {
							if _, err := pc.WriteTo([]byte("x"), udpServer); err != nil {
								errs <- err
								return
							}
						}
					}()
				}
				time.Sleep(5 * time.Millisecond)
				c.end(s, cancel)
				for range writers {
					select {
					case err := <-errs:
						if !errors.Is(err, c.want) || errors.Is(err, ErrNoTunnel) {
							wrong++
							t.Logf("a writer's first error: %v", err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("a writer is still writing 5 s after the end")
					}
				}
			}
			if wrong > 0 {
				t.Errorf("%d of %d writers did not get %v first", wrong, rounds*writers, c.want)
			}
		})
	}
}

// TestSupervisorEndedIsSentAfterConnected ends the second tunnel before its
// sockets are bound.
func TestSupervisorEndedIsSentAfterConnected(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Pushes: []string{pushWith("10.88.0.4"), pushWith("10.88.0.6")}})
	var tunnels atomic.Int32
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, func(tn *Tunnel) {
		if tunnels.Add(1) != 2 {
			return
		}
		if !srv.Message(0, "RESTART") {
			t.Error("the fake server could not send RESTART")
		}
		select {
		case <-tn.Done():
		case <-time.After(5 * time.Second):
			t.Error("the second tunnel did not end")
		}
	})
	listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	want := []EventKind{EventConnected, EventAddressChanged, EventEnded, EventDisconnected}
	var got []EventKind
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for len(got) < len(want) {
		select {
		case e := <-s.Events():
			if slices.Contains(want, e.Kind) {
				got = append(got, e.Kind)
			}
		case <-timer.C:
			t.Fatalf("events %q within 10 s, want %q", got, want)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events %q, want %q", got, want)
	}
}

// TestSupervisorSendsEndedOnce: an ordinary reconnect sends the tunnel's
// ended event once, before disconnected.
func TestSupervisorSendsEndedOnce(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	awaitEvent(t, s, EventConnected)
	if !srv.Message(0, "RESTART") {
		t.Fatal("the fake server could not send RESTART")
	}
	ended := 0
	for timer := time.After(10 * time.Second); ; {
		select {
		case e := <-s.Events():
			switch e.Kind {
			case EventEnded:
				ended++
			case EventDisconnected:
				if ended != 1 {
					t.Fatalf("%d ended events before disconnected, want 1", ended)
				}
				return
			}
		case <-timer:
			t.Fatal("no disconnected event within 10 s")
		}
	}
}

func TestSupervisorCountsADroppedEnded(t *testing.T) {
	s := &Supervisor{events: make(chan Event, 1)}
	tn := newTunnel(nil)
	tn.emit(Event{Kind: EventEnded})
	s.up(tn)
	if e := <-s.events; e.Kind != EventConnected || e.Lost != 0 {
		t.Fatalf("first event %q with Lost %d, want connected with 0", e.Kind, e.Lost)
	}
	s.forward(Event{Kind: EventDisconnected})
	if e := <-s.events; e.Lost != 1 {
		t.Fatalf("Lost %d on the event after a dropped ended, want 1", e.Lost)
	}
}

func TestSupervisorEndsOnAuthFailed(t *testing.T) {
	for _, msg := range []string{"AUTH_FAILED", "AUTH_FAILED,TEMP"} {
		t.Run(msg, func(t *testing.T) {
			srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
			s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
			awaitEvent(t, s, EventConnected)
			if !srv.Message(0, msg) {
				t.Fatalf("the fake server could not send %s", msg)
			}
			if e := awaitEvent(t, s, EventDisconnected); e.Wait != 0 || !errors.Is(e.Err, KindAuthFailed) {
				t.Errorf("disconnected carries %v and a wait of %v, want auth failed and none", e.Err, e.Wait)
			}
			select {
			case <-s.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the supervisor did not end")
			}
			if !errors.Is(s.Err(), KindAuthFailed) {
				t.Errorf("Err %v, want auth failed", s.Err())
			}
			if n := srv.Resets(); n != 1 {
				t.Errorf("the server saw %d connects, want 1", n)
			}
		})
	}
}

func TestSupervisorSocketDeadline(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Push: fakeserver.Push})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	_ = pc.SetDeadline(time.Now().Add(-time.Second))
	_, _, err := pc.ReadFrom(make([]byte, 10))
	wantDeadline(t, "ReadFrom", "read", err)
	_, err = pc.WriteTo([]byte("x"), udpServer)
	wantDeadline(t, "WriteTo", "write", err)
}

// TestSupervisorWritesArrive reads at the server what the socket wrote on
// each of two tunnels with different addresses.
func TestSupervisorWritesArrive(t *testing.T) {
	srv := fakeserver.Start(t, fakeserver.Options{Pushes: []string{pushWith("10.88.0.4"), pushWith("10.88.0.6")}})
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	for i, want := range []struct{ from, payload string }{{"10.88.0.4:5000", "first"}, {"10.88.0.6:5000", "second"}} {
		if i > 0 {
			restart(t, s, srv)
		}
		awaitEvent(t, s, EventConnected)
		if n, err := pc.WriteTo([]byte(want.payload), udpServer); err != nil || n != len(want.payload) {
			t.Fatalf("write %d: %d, %v", i, n, err)
		}
		from, to, payload := awaitDatagram(t, srv)
		if from.String() != want.from || to != serverSide || payload != want.payload {
			t.Fatalf("the server got %q from %v to %v, want %q from %s to %v", payload, from, to, want.payload, want.from, serverSide)
		}
	}
}

// awaitDatagram returns the first UDP datagram the latest client sent.
func awaitDatagram(t *testing.T, srv *fakeserver.Server) (from, to netip.AddrPort, payload string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		for _, a := range srv.Arrivals() {
			p := a.IP
			if len(p) < 28 || p[0] != 0x45 || p[9] != 17 {
				continue // a ping
			}
			addr := func(ip, port int) netip.AddrPort {
				return netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[ip:ip+4])), binary.BigEndian.Uint16(p[port:]))
			}
			return addr(12, 20), addr(16, 22), string(p[28:])
		}
	}
	t.Fatal("no datagram reached the server within 5 s")
	return
}
