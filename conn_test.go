package burrow

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// wantDeadline checks err is a passed deadline as net's own sockets report
// one.
func wantDeadline(t *testing.T, what, op string, err error) {
	t.Helper()
	oe, ok := errors.AsType[*net.OpError](err)
	if !ok || oe.Op != op || !oe.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) || !strings.HasSuffix(err.Error(), ": i/o timeout") {
		t.Errorf("%s past its deadline: %#v, want a %s OpError holding os.ErrDeadlineExceeded", what, err, op)
	}
}

// soon runs f and fails the test if it has not returned in 5 s.
func soon(t *testing.T, what string, f func() error) error {
	t.Helper()
	out := make(chan error, 1)
	go func() { out <- f() }()
	select {
	case err := <-out:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return within 5 s", what)
		return nil
	}
}

// tcpPair is a dialed connection and the one its listener accepted.
func tcpPair(t *testing.T) (dialed, accepted net.Conn) {
	t.Helper()
	ta, tb := tunnelPair(t, 1439)
	ln, err := tb.ListenTCP(netip.AddrPortFrom(addrB, 8080))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			got <- c
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialed, err = ta.DialContext(ctx, "tcp", "10.88.0.5:8080")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dialed.Close() })
	select {
	case accepted = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no connection accepted within 5 s")
	}
	t.Cleanup(func() { _ = accepted.Close() })
	return dialed, accepted
}

func udpSockets(t *testing.T) (listening net.PacketConn, dialed net.Conn) {
	t.Helper()
	ta, _ := tunnelPair(t, 1439)
	pc, err := ta.ListenUDP(netip.AddrPortFrom(addrA, 5000))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	c, err := ta.DialContext(context.Background(), "udp", "10.88.0.5:9")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return pc, c
}

func readFrom(pc net.PacketConn) func() error {
	return func() error { _, _, err := pc.ReadFrom(make([]byte, 10)); return err }
}

func read(c net.Conn) func() error {
	return func() error { _, err := c.Read(make([]byte, 10)); return err }
}

func TestDeadlineAlreadyPassed(t *testing.T) {
	past := time.Now().Add(-time.Second)
	listening, udp := udpSockets(t)
	dialedPC, ok := udp.(net.PacketConn)
	if !ok {
		t.Fatalf("a dialed UDP connection (%T) is not a net.PacketConn", udp)
	}
	for name, pc := range map[string]net.PacketConn{"a UDP socket": listening, "a dialed UDP socket": dialedPC} {
		_ = pc.SetDeadline(past)
		wantDeadline(t, "ReadFrom on "+name, "read", soon(t, "ReadFrom", readFrom(pc)))
		_, err := pc.WriteTo([]byte("x"), udpServer)
		wantDeadline(t, "WriteTo on "+name, "write", err)
	}
	dialed, accepted := tcpPair(t)
	for name, c := range map[string]net.Conn{"a dialed UDP connection": udp, "a dialed TCP connection": dialed, "an accepted TCP connection": accepted} {
		_ = c.SetDeadline(past)
		wantDeadline(t, "Read on "+name, "read", soon(t, "Read", read(c)))
		_, err := c.Write([]byte("x"))
		wantDeadline(t, "Write on "+name, "write", err)
	}
}

func TestDeadlinePassesDuringARead(t *testing.T) {
	listening, _ := udpSockets(t)
	_ = listening.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	wantDeadline(t, "a blocked ReadFrom", "read", soon(t, "ReadFrom", readFrom(listening)))
	dialed, _ := tcpPair(t)
	_ = dialed.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	wantDeadline(t, "a blocked Read", "read", soon(t, "Read", read(dialed)))
}

// TestDeadlineKeepsGonetsError: only the cause of the error is replaced.
func TestDeadlineKeepsGonetsError(t *testing.T) {
	dialed, _ := tcpPair(t)
	_ = dialed.SetDeadline(time.Now().Add(-time.Second))
	_, inner := dialed.(tcpConn).TCPConn.Read(make([]byte, 10))
	_, outer := dialed.Read(make([]byte, 10))
	if inner == nil || outer == nil || inner.Error() != outer.Error() {
		t.Fatalf("error %q, want gonet's own text %q", outer, inner)
	}
}

func TestPartialWriteCountsItsBytes(t *testing.T) {
	dialed, _ := tcpPair(t) // the accepted side never reads
	_ = dialed.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	big := make([]byte, 64<<20)
	n := 0
	err := soon(t, "Write", func() (err error) { n, err = dialed.Write(big); return err })
	wantDeadline(t, "a blocked Write", "write", err)
	if n == 0 || n == len(big) {
		t.Fatalf("the write counted %d of %d bytes, want some", n, len(big))
	}
}

func TestClosedSocketIsNotADeadline(t *testing.T) {
	listening, _ := udpSockets(t)
	dialed, _ := tcpPair(t)
	_ = listening.Close()
	_ = dialed.Close()
	for name, f := range map[string]func() error{
		"a UDP read":  readFrom(listening),
		"a UDP write": func() error { _, err := listening.WriteTo([]byte("x"), udpServer); return err },
		"a TCP read":  read(dialed),
		"a TCP write": func() error { _, err := dialed.Write([]byte("x")); return err },
	} {
		if err := soon(t, name, f); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s on a closed socket gave %v, want an error that is not a deadline", name, err)
		}
	}
}

// TestDialPastItsContextsDeadline: a context's deadline is not a socket's.
func TestDialPastItsContextsDeadline(t *testing.T) {
	ta, _ := tunnelPair(t, 1439)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := soon(t, "DialContext", func() error { _, err := ta.DialContext(ctx, "tcp", "10.88.0.99:1"); return err })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial: %v, want context.DeadlineExceeded", err)
	}
}

// TestConnectionsKeepTheirOtherMethods: callers reach these by assertion.
func TestConnectionsKeepTheirOtherMethods(t *testing.T) {
	dialed, accepted := tcpPair(t)
	for name, c := range map[string]net.Conn{"dialed": dialed, "accepted": accepted} {
		if _, ok := c.(interface {
			CloseRead() error
			CloseWrite() error
		}); !ok {
			t.Fatalf("a %s connection (%T) has no CloseRead and CloseWrite", name, c)
		}
	}
	if _, err := dialed.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if err := dialed.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err := soon(t, "the peer's read", func() (err error) { got, err = io.ReadAll(accepted); return err }); err != nil || string(got) != "last" {
		t.Fatalf("the peer read %q, %v; want %q and EOF", got, err, "last")
	}

	ta, _ := tunnelPair(t, 1439)
	ln, err := ta.ListenTCP(netip.AddrPortFrom(addrA, 8081))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sd, ok := ln.(interface{ Shutdown() })
	if !ok {
		t.Fatalf("a listener (%T) has no Shutdown", ln)
	}
	out := make(chan error, 1)
	go func() { _, err := ln.Accept(); out <- err }()
	sd.Shutdown()
	if err := soon(t, "Accept after Shutdown", func() error { return <-out }); err == nil {
		t.Fatal("Accept returned a connection after Shutdown")
	}
	if pc, _ := udpSockets(t); pc.(interface{ RemoteAddr() net.Addr }).RemoteAddr() != nil {
		t.Error("an unconnected UDP socket has a remote address")
	}
}

func TestFailedSocketsAreNil(t *testing.T) {
	ta, _ := tunnelPair(t, 1439)
	at := netip.AddrPortFrom(addrA, 5000)
	pc, err := ta.ListenUDP(at)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if again, err := ta.ListenUDP(at); err == nil || again != nil {
		t.Errorf("a second ListenUDP on one port gave %v, %v; want nil and an error", again, err)
	}
	ln, err := ta.ListenTCP(at)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if again, err := ta.ListenTCP(at); err == nil || again != nil {
		t.Errorf("a second ListenTCP on one port gave %v, %v; want nil and an error", again, err)
	}
}
