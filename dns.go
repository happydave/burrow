package burrow

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// dnsAttempt bounds one query to one server.
const dnsAttempt = 5 * time.Second

var errNXDomain = errors.New("no such host")

// lookup resolves host through the stack to the configured DNS servers
// only: never the host's resolver, hosts file or search domains. An IP
// literal is returned as it is. Only A records are asked for, since the
// tunnel is IPv4.
func (s *stack) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	notFound := &net.DNSError{Err: errNXDomain.Error(), Name: host, IsNotFound: true}
	if !isDomainName(host) {
		return nil, notFound
	}
	if len(s.dns) == 0 {
		return nil, &net.DNSError{Err: errNoDNS.Error(), Name: host}
	}
	fq := host
	if fq[len(fq)-1] != '.' {
		fq += "."
	}
	name, err := dnsmessage.NewName(fq)
	if err != nil {
		return nil, notFound
	}
	var last error
	for _, srv := range s.dns {
		ips, err := s.query(ctx, srv, name)
		switch {
		case errors.Is(err, errNXDomain):
			return nil, notFound
		case err == nil && len(ips) == 0:
			return nil, notFound
		case err == nil:
			return ips, nil
		case ctx.Err() != nil:
			return nil, &net.DNSError{Err: ctx.Err().Error(), Name: host, IsTimeout: true}
		}
		last = err
	}
	return nil, &net.DNSError{Err: last.Error(), Name: host, IsTemporary: true}
}

// query asks server for name's A records over UDP, and again over TCP when
// the UDP reply is truncated.
func (s *stack) query(ctx context.Context, server netip.Addr, name dnsmessage.Name) ([]netip.Addr, error) {
	qctx, cancel := context.WithTimeout(ctx, dnsAttempt)
	defer cancel()
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	req, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}).Pack()
	if err != nil {
		return nil, err
	}
	ips, truncated, err := s.queryUDP(qctx, server, id, q, req)
	if err != nil || !truncated {
		return ips, err
	}
	return s.queryTCP(qctx, server, id, q, req)
}

func (s *stack) queryUDP(ctx context.Context, server netip.Addr, id uint16, q dnsmessage.Question, req []byte) ([]netip.Addr, bool, error) {
	ra := fullAddr(netip.AddrPortFrom(server, 53))
	c, err := gonet.DialUDP(s.s, nil, &ra, ipv4.ProtocolNumber)
	if err != nil {
		return nil, false, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	if _, err := c.Write(req); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, false, ctx.Err()
			}
			return nil, false, err
		}
		// A reply that fills the buffer may have been cut short.
		ips, truncated, err := parseReply(buf[:n], id, q)
		if errors.Is(err, errForeignReply) {
			continue
		}
		return ips, truncated || n == len(buf), err
	}
}

func (s *stack) queryTCP(ctx context.Context, server netip.Addr, id uint16, q dnsmessage.Question, req []byte) ([]netip.Addr, error) {
	c, err := gonet.DialContextTCP(ctx, s.s, fullAddr(netip.AddrPortFrom(server, 53)), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(req)))
	if _, err := c.Write(append(msg, req...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	ips, _, err := parseReply(body, id, q)
	if errors.Is(err, errForeignReply) {
		return nil, errors.New("the DNS server answered a different query")
	}
	return ips, err
}

// errForeignReply marks a message that is not the reply to this query.
var errForeignReply = errors.New("not the reply to this query")

// parseReply checks that b answers the query id for q and returns its A
// records and whether it was truncated.
func parseReply(b []byte, id uint16, q dnsmessage.Question) ([]netip.Addr, bool, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || h.ID != id {
		return nil, false, errForeignReply
	}
	rq, err := p.Question()
	if err != nil || rq.Type != q.Type || rq.Class != q.Class || !equalFold(rq.Name.String(), q.Name.String()) {
		return nil, false, errForeignReply
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, false, err
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, false, errNXDomain
	default:
		return nil, false, fmt.Errorf("the DNS server answered %v", h.RCode)
	}
	if h.Truncated {
		return nil, true, nil
	}
	var ips []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return ips, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if ah.Type != dnsmessage.TypeA || ah.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
			continue
		}
		a, err := p.AResource()
		if err != nil {
			return nil, false, err
		}
		ips = append(ips, netip.AddrFrom4(a.A))
	}
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// isDomainName reports whether s is a syntactically valid DNS name: labels
// of 1 to 63 letters, digits, hyphens or underscores, not starting or
// ending with a hyphen, 253 characters in all.
func isDomainName(s string) bool {
	if s == "." {
		return false
	}
	if s != "" && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	label := 0
	for i := range len(s) {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_':
			label++
		case c == '-':
			if label == 0 || i+1 == len(s) || s[i+1] == '.' {
				return false
			}
			label++
		case c == '.':
			if label == 0 {
				return false
			}
			label = 0
			continue
		default:
			return false
		}
		if label > 63 {
			return false
		}
	}
	return label > 0
}
