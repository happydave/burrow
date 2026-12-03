package burrow

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// blockingPath is a packet path whose writes wait for release.
type blockingPath struct {
	release chan struct{}
	mu      sync.Mutex
	got     int
}

func (p *blockingPath) WritePacket([]byte) error {
	<-p.release
	p.mu.Lock()
	p.got++
	p.mu.Unlock()
	return nil
}

func (p *blockingPath) ReadPacket(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestStackWaitsForTheLink(t *testing.T) {
	path := &blockingPath{release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(path.release) })
	st, err := newStack(path, addrA, nil, 1400)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.close)
	t.Cleanup(unblock) // runs first, so close does not wait on a held pump
	pc, err := st.listenUDP(netip.AddrPortFrom(addrA, 5000))
	if err != nil {
		t.Fatal(err)
	}
	to := udpServer
	// The pump takes the first datagram and waits in the path; the second
	// waits for the pump.
	if _, err := pc.WriteTo([]byte("one"), to); err != nil {
		t.Fatal(err)
	}
	second := make(chan error, 1)
	go func() { _, err := pc.WriteTo([]byte("two"), to); second <- err }()
	select {
	case err := <-second:
		t.Fatalf("the second write returned (%v) while the link was busy; it must wait, not drop", err)
	case <-time.After(200 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("the second write: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second write did not finish after the link was released")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		path.mu.Lock()
		got := path.got
		path.mu.Unlock()
		if got >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the path got %d packets, want both", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestStackCloseUnderWriters closes a stack while UDP and TCP writers are
// sending; none may panic, and each must return soon after.
func TestStackCloseUnderWriters(t *testing.T) {
	for round := range 200 {
		ta, tb := tunnelPair(t, 1400)
		ln, err := tb.ListenTCP(netip.AddrPortFrom(addrB, 8080))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					buf := make([]byte, 4096)
					for {
						if _, err := c.Read(buf); err != nil {
							return
						}
					}
				}()
			}
		}()
		var wg sync.WaitGroup
		for i := range 8 {
			pc, err := ta.ListenUDP(netip.AddrPortFrom(addrA, uint16(6000+i)))
			if err != nil {
				t.Fatal(err)
			}
			wg.Go(func() {
				for {
					if _, err := pc.WriteTo(make([]byte, 512), udpServer); err != nil {
						return
					}
				}
			})
			c, err := ta.DialContext(context.Background(), "tcp", "10.88.0.5:8080")
			if err != nil {
				t.Fatal(err)
			}
			wg.Go(func() {
				buf := make([]byte, 8192)
				for {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			})
		}
		time.Sleep(5 * time.Millisecond)
		closeWithin(t, ta)
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("round %d: writers still running 1 s after the stack closed", round)
		}
		ln.Close()
		closeWithin(t, tb)
	}
}

// feedPath hands the stack the packets it holds, then waits.
type feedPath struct{ in chan []byte }

func (p *feedPath) WritePacket([]byte) error { return nil }
func (p *feedPath) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case b := <-p.in:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestStackRefusesPacketsThatAreNotIPv4(t *testing.T) {
	path := &feedPath{in: make(chan []byte, 2)}
	st, err := newStack(path, addrA, nil, 1400)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.close)
	path.in <- nil
	path.in <- append([]byte{0x60}, make([]byte, 39)...) // an IPv6 header
	deadline := time.Now().Add(5 * time.Second)
	for st.injectErrors.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d inject errors, want 2", st.injectErrors.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.received.Load() != 0 {
		t.Fatalf("%d packets injected, want none", st.received.Load())
	}
}
