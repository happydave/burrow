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
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsAttempt bounds one query to one server. Tests shorten it.
var dnsAttempt = 5 * time.Second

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
	if !isDomainName(host) || numericTLD(host) {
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
	// Two passes over the servers, so one lost datagram does not fail the
	// lookup.
	var last error
	for range 2 {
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
	}
	timeout := errors.Is(last, context.DeadlineExceeded) || errors.Is(last, os.ErrDeadlineExceeded)
	if ne, ok := errors.AsType[net.Error](last); ok && ne.Timeout() {
		timeout = true
	}
	return nil, &net.DNSError{Err: last.Error(), Name: host, IsTimeout: timeout, IsTemporary: true}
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
	c, err := s.udp(nil, &ra)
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
		ips, truncated, err := parseReply(buf[:n], id, q)
		switch {
		case errors.Is(err, errForeignReply):
			continue
		case err != nil && n == len(buf):
			// A reply that fills the buffer and does not parse was cut
			// short: ask again over TCP.
			return nil, true, nil
		}
		return ips, truncated, err
	}
}

func (s *stack) queryTCP(ctx context.Context, server netip.Addr, id uint16, q dnsmessage.Question, req []byte) ([]netip.Addr, error) {
	c, err := s.dialTCP(ctx, fullAddr(netip.AddrPortFrom(server, 53)))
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
	ips, truncated, err := parseReply(body, id, q)
	switch {
	case errors.Is(err, errForeignReply):
		return nil, errors.New("the DNS server answered a different query")
	case err == nil && truncated:
		return nil, errors.New("the DNS server truncated its reply over TCP")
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
	// An A record counts only for the queried name, or a name the answer
	// reaches from it through CNAME records.
	type rec struct {
		owner, target string
		a             netip.Addr
	}
	var recs []rec
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		owner := lower(ah.Name.String())
		switch {
		case ah.Class == dnsmessage.ClassINET && ah.Type == dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, false, err
			}
			recs = append(recs, rec{owner: owner, a: netip.AddrFrom4(a.A)})
		case ah.Class == dnsmessage.ClassINET && ah.Type == dnsmessage.TypeCNAME:
			c, err := p.CNAMEResource()
			if err != nil {
				return nil, false, err
			}
			recs = append(recs, rec{owner: owner, target: lower(c.CNAME.String())})
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, false, err
			}
		}
	}
	names := map[string]bool{lower(q.Name.String()): true}
	for range len(recs) {
		for _, r := range recs {
			if r.target != "" && names[r.owner] {
				names[r.target] = true
			}
		}
	}
	var ips []netip.Addr
	for _, r := range recs {
		if r.a.IsValid() && names[r.owner] {
			ips = append(ips, r.a)
		}
	}
	return ips, false, nil
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// numericTLD reports whether a name's last label is all digits, as in a
// mistyped address such as 10.0.0.256: no such name exists.
func numericTLD(s string) bool {
	s = strings.TrimSuffix(s, ".")
	last := s[strings.LastIndexByte(s, '.')+1:]
	for i := range len(last) {
		if last[i] < '0' || last[i] > '9' {
			return false
		}
	}
	return last != ""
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
