package burrow

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/happydave/burrow/internal/session"
)

// dnsPair joins two tunnels, A resolving through dns, B serving.
func dnsPair(t *testing.T, dns []netip.Addr) (*Tunnel, *Tunnel) {
	t.Helper()
	ca, cb := newFakePair()
	ta, tb := newTunnel(nil), newTunnel(nil)
	if err := ta.start(ca, session.Push{Local: addrA, Remote: addrB}, dns, 1400); err != nil {
		t.Fatal(err)
	}
	if err := tb.start(cb, session.Push{Local: addrB, Remote: addrA}, nil, 1400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeWithin(t, ta); closeWithin(t, tb) })
	return ta, tb
}

// responder answers A queries on B's port 53, over UDP and TCP:
// svc.test and big.test are addrB, gone.test does not exist, big.test is
// truncated over UDP, and wrongid.test is answered with the wrong ID.
type responder struct{ udpQueries, tcpQueries atomic.Int64 }

func (r *responder) answer(req []byte, overUDP bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	resp := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{q}}
	switch q.Name.String() {
	case "svc.test.", "big.test.", "wrongid.test.":
		if q.Name.String() == "big.test." && overUDP {
			resp.Truncated = true
			break
		}
		resp.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: addrB.As4()},
		}}
	default:
		resp.RCode = dnsmessage.RCodeNameError
	}
	if q.Name.String() == "wrongid.test." {
		resp.ID++ // a full answer, to the wrong query
	}
	b, _ := resp.Pack()
	return b
}

func (r *responder) serve(t *testing.T, tb *Tunnel) {
	t.Helper()
	pc, err := tb.ListenUDP(netip.AddrPortFrom(addrB, 53))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tb.ListenTCP(netip.AddrPortFrom(addrB, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			r.udpQueries.Add(1)
			if b := r.answer(buf[:n], true); b != nil {
				_, _ = pc.WriteTo(b, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				req := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				r.tcpQueries.Add(1)
				b := r.answer(req, false)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
			}()
		}
	}()
}

func TestDNSResolvesAndDials(t *testing.T) {
	ta, tb := dnsPair(t, []netip.Addr{addrB})
	var r responder
	r.serve(t, tb)
	ln, err := tb.ListenTCP(netip.AddrPortFrom(addrB, 8080))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := ta.DialContext(ctx, "tcp", "svc.test:8080")
	if err != nil {
		t.Fatalf("dialling by name: %v", err)
	}
	c.Close()
	if r.udpQueries.Load() == 0 {
		t.Fatal("the name was resolved without asking the configured server")
	}
}

func TestDNSRefusals(t *testing.T) {
	ta, tb := dnsPair(t, []netip.Addr{addrB})
	var r responder
	r.serve(t, tb)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := ta.DialContext(ctx, "tcp", "gone.test:80")
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("a name that does not exist: %v, want a not-found DNS error", err)
	}

	ips, err := ta.stack.lookup(ctx, "big.test")
	if err != nil || len(ips) != 1 || ips[0] != addrB || r.tcpQueries.Load() == 0 {
		t.Fatalf("a truncated reply: %v, %v after %d TCP queries; want %v over TCP", ips, err, r.tcpQueries.Load(), addrB)
	}

	short, cancelShort := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancelShort()
	if ips, err := ta.stack.lookup(short, "wrongid.test"); err == nil {
		t.Fatalf("a reply with the wrong ID was accepted: %v", ips)
	}

	before := r.udpQueries.Load()
	if _, err := ta.stack.lookup(ctx, "not a name!"); !errors.As(err, &de) || !de.IsNotFound || r.udpQueries.Load() != before {
		t.Fatalf("an invalid name: %v after %d queries, want not found without asking", err, r.udpQueries.Load()-before)
	}

	for _, network := range []string{"ping", "ping4", "ip4", "unix"} {
		if _, err := ta.DialContext(ctx, network, "10.88.0.5:80"); !errors.As(err, new(net.UnknownNetworkError)) {
			t.Errorf("network %q: %v, want an unknown network", network, err)
		}
	}
}

func TestDNSNoServers(t *testing.T) {
	ta, tb := dnsPair(t, nil)
	ln, err := tb.ListenTCP(netip.AddrPortFrom(addrB, 8080))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	var de *net.DNSError
	if _, err := ta.DialContext(ctx, "tcp", "svc.test:8080"); !errors.As(err, &de) || time.Since(start) > time.Second {
		t.Fatalf("a name with no DNS servers: %v after %v, want a DNS error at once", err, time.Since(start))
	}
	c, err := ta.DialContext(ctx, "tcp", "10.88.0.5:8080")
	if err != nil {
		t.Fatalf("an IP literal with no DNS servers: %v", err)
	}
	c.Close()
}

func TestIsDomainName(t *testing.T) {
	for s, want := range map[string]bool{
		"svc.test": true, "svc.test.": true, "a-b.c_d.e": true, "": false, ".": false, "a..b": false,
		"-a.b": false, "a-.b": false, "a b": false, string(make([]byte, 64)) + ".b": false,
	} {
		if got := isDomainName(s); got != want {
			t.Errorf("isDomainName(%q) = %v, want %v", s, got, want)
		}
	}
}
