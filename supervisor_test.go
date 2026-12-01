package burrow

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/happydave/burrow/internal/fakeserver"
)

var (
	serverSide = netip.MustParseAddrPort("10.88.0.1:9")
	firstLocal = netip.MustParseAddr("10.88.0.4")
)

// pushWith is the fake server's push with local as the client's address.
func pushWith(local string) string {
	return strings.Replace(fakeserver.Push, "ifconfig 10.88.0.4 ", "ifconfig "+local+" ", 1)
}

func startSupervisor(t *testing.T, srv *fakeserver.Server, retry time.Duration, hook func()) (*Supervisor, Config) {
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
	// The second tunnel's rebind waits 200 ms: an address changed event sent
	// before the rebind lets the datagram below reach an unbound port.
	s, _ := startSupervisor(t, srv, 20*time.Millisecond, func() {
		if tunnels.Add(1) == 2 {
			time.Sleep(200 * time.Millisecond)
		}
	})
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	e := awaitEvent(t, s, EventAddressChanged)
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
	s, _ := startSupervisor(t, srv, 500*time.Millisecond, nil)
	pc := listen(t, s, 5000)
	awaitEvent(t, s, EventConnected)
	restart(t, s, srv)
	start := time.Now()
	_, err := pc.WriteTo([]byte("lost"), net.UDPAddrFromAddrPort(serverSide))
	if !errors.Is(err, ErrNoTunnel) {
		t.Fatalf("write in the gap: %v, want ErrNoTunnel", err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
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
	// The reconnect takes well under 400 ms, so the next tunnel's socket
	// holds the deadline, not the gap.
	_ = pc.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	start := time.Now()
	r := readOnce(pc)
	restart(t, s, srv)
	awaitEvent(t, s, EventConnected)
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("the reconnect took %v; the check needs it inside the deadline", d)
	}
	res := await(t, r, 5*time.Second, "the read with a deadline across the restart")
	if d := time.Since(start); !timedOut(res.err) || d < 400*time.Millisecond || d > 2*time.Second {
		t.Fatalf("read returned %v after %v, want a timeout between 400 ms and 2 s", res.err, d)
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
	if res := await(t, r, time.Second, "the waiting read after a new deadline"); !timedOut(res.err) {
		t.Fatalf("read returned %+v, want a timeout", res)
	}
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

// setConn binds d to pc as a new tunnel would.
func setConn(d *durableUDP, pc net.PacketConn) {
	d.mu.Lock()
	d.cur, d.tdone = pc, make(chan struct{})
	d.changed(true)
	d.mu.Unlock()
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
		go func() { _, err := d.WriteTo([]byte("x"), nil); out <- err }()
		<-entered
		d.unbind()
		unblock()
		if err := <-out; !errors.Is(err, ErrNoTunnel) {
			t.Fatalf("write racing an unbind: %v, want ErrNoTunnel", err)
		}
	})
	t.Run("a dead tunnel's read error waits for the next bind", func(t *testing.T) {
		d := newSocket()
		dead := newFake()
		dead.read = func() (string, error) { return "", errors.New("the stack is closed") }
		setConn(d, dead)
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
				if _, err := d.WriteTo([]byte("x"), nil); errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Go(func() {
		for {
			_ = d.SetReadDeadline(time.Now().Add(time.Millisecond))
			if _, err := d.WriteTo(nil, nil); errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	for range 200 {
		fc := newFake()
		fc.read = func() (string, error) { return "x", nil }
		fc.write = func() error { return nil }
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
