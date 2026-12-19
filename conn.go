package burrow

import (
	"errors"
	"net"
	"os"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// udpConn, tcpConn and tcpListener are gonet's types with a passed deadline
// reported as os.ErrDeadlineExceeded, as net's own sockets do. A listener
// accepts tcpConns. Every other method is gonet's.
type (
	udpConn     struct{ *gonet.UDPConn }
	tcpConn     struct{ *gonet.TCPConn }
	tcpListener struct{ *gonet.TCPListener }
)

// deadlineErr puts os.ErrDeadlineExceeded in place of gonet's own timeout
// error, which matches nothing a caller can name. gonet gives a timeout
// only for a passed deadline.
func deadlineErr(err error) error {
	oe, ok := errors.AsType[*net.OpError](err)
	if !ok || !oe.Timeout() {
		return err
	}
	e := *oe
	e.Err = os.ErrDeadlineExceeded
	return &e
}

func (c udpConn) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	return n, deadlineErr(err)
}

func (c udpConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.UDPConn.ReadFrom(b)
	return n, addr, deadlineErr(err)
}

func (c udpConn) Write(b []byte) (int, error) {
	n, err := c.UDPConn.Write(b)
	return n, deadlineErr(err)
}

func (c udpConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.UDPConn.WriteTo(b, addr)
	return n, deadlineErr(err)
}

func (c tcpConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	return n, deadlineErr(err)
}

func (c tcpConn) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	return n, deadlineErr(err)
}

func (l tcpListener) Accept() (net.Conn, error) {
	c, err := l.TCPListener.Accept()
	if err != nil {
		return nil, err
	}
	return tcpConn{c.(*gonet.TCPConn)}, nil
}
