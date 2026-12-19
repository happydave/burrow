package burrow

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/happydave/burrow/internal/admission"
)

// Version is burrow's version, sent to servers as IV_VER=burrow-<Version>.
const Version = "0.2.0"

// Config is everything a connection needs.
type Config struct {
	// Remotes are the servers, host:port over UDP, tried in order. A host
	// name is resolved, and each of its addresses tried in turn.
	Remotes []string
	// RootCAs verifies the server's certificate; Certificate is the client's.
	RootCAs     *x509.CertPool
	Certificate tls.Certificate
	// PushTimeout and HandshakeWindow default to 60 s each.
	PushTimeout     time.Duration
	HandshakeWindow time.Duration
	// ConnectTimeout bounds the wait for one remote's answer before the
	// next is tried (server-poll-timeout); zero means 120 s. The handshake
	// window bounds it too.
	ConnectTimeout time.Duration
	// ResolveRetry is how long a failed name lookup is retried, once a
	// second: zero means for the remote's whole connect timeout, negative
	// means one try.
	ResolveRetry time.Duration
	// RenegInterval is how long a data key lasts before burrow renegotiates
	// (reneg-sec); zero means an hour, negative leaves renegotiation to the
	// server.
	RenegInterval time.Duration
	// ConnectRetry and ConnectRetryCap are the Redialer's backoff base and
	// cap; zero means 1 s and 300 s.
	ConnectRetry, ConnectRetryCap time.Duration
	// Dialer opens the UDP socket; nil means a net.Dialer.
	Dialer Dialer
	// AdmissionStore keeps attempt history for the admission guard. Nil
	// means a store in this process's memory, shared by all Connect calls
	// that leave it nil. AdmissionPolicy nil means DefaultAdmissionPolicy;
	// one that is set needs a window above zero.
	// AdmissionDomain names the ban domain; empty means one domain for all
	// of the configuration's remote hosts.
	AdmissionStore  AdmissionStore
	AdmissionPolicy *AdmissionPolicy
	AdmissionDomain string
	// DNS servers answer name lookups made through the tunnel: IPv4
	// addresses, asked in order, twice over, for A records only.
	DNS []netip.Addr
	// TunMTU is the tunnel MTU when the server pushes none; zero means
	// 1500.
	TunMTU int
	// MSSFix bounds the outer IP packet (mtu semantics), or with
	// MSSFixPayload the UDP payload, as mssfix without the mtu keyword.
	// Zero means DefaultMSSFix; negative disables the bound.
	MSSFix        int
	MSSFixPayload bool
	// CloseWait bounds Close's wait for the server to acknowledge EXIT;
	// zero means 2 s.
	CloseWait time.Duration
	// InsecureKeyLog, when set, receives every TLS session's secrets in the
	// NSS key-log format, which decrypts anything captured from the
	// tunnel's control channel. For debugging burrow's own sessions only.
	InsecureKeyLog io.Writer
	// StatsInterval is how often a counters event is sent; zero means
	// 60 s, negative none.
	StatsInterval time.Duration
	// Logger, if set, receives stage events at Debug and errors at Warn.
	Logger *slog.Logger
	// RawPackets gives the caller IP packets through ReadPacket and
	// WritePacket instead of a network stack.
	RawPackets bool
}

// Dialer opens the link's UDP socket.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// AdmissionStore keeps the admission guard's attempt history.
// NewMemoryStore and NewFileStore return this package's stores; a store
// shared by several hosts can be written outside it, and the admissiontest
// package checks one against this contract.
//
// Reserve decides with AdmissionAllowed over the domain's records, using
// the now it is given and not its own clock, and then, as one atomic step
// with respect to every other Reserve on the same history, either refuses
// or appends a pending record with a new non-empty ID, the domain, the
// remote, now and the policy's window. The ID is unique across every domain
// of the history, since Complete is given the ID alone. A refusal wraps
// ErrAdmissionRefused and adds no record. A policy with no positive window
// is refused.
//
// Reserve returns promptly once ctx is done. ctx may have no deadline, so a
// store that waits on a network bounds its own wait. Any error from Reserve
// stops the attempt before a packet is sent; it is reported as kind
// KindAdmissionRefused at the link stage, or KindCanceled when the
// attempt's context has ended. A Reserve canceled after the store recorded
// it leaves a pending record that burrow has no ID to complete: it counts
// until it leaves the window.
//
// A pending record counts as refused until it leaves the window, so an
// attempt whose process died still counts, and so does a record whose
// outcome is not one of the Outcome values. Complete sets the outcome of
// the record with that ID, and an unknown ID is an error. burrow calls it
// once per reserved attempt, with a context that is not canceled with the
// attempt but is bounded at a few seconds. Records returns a domain's
// records in any order; a domain with none returns none and no error.
//
// A store may drop a record once it is older than both a day and the
// record's Window, so a long window holds every record that long: more
// records kept, and for the file store, more rewritten on each attempt.
// A history shared across hosts relies on their clocks agreeing to within
// a small part of the window.
//
// The Redialer waits and tries again after a refusal or a store error. It
// gives up only on an error wrapping ErrAdmissionStoreUnusable, which a
// store returns when retrying cannot help; the file store does so for a
// missing directory, a refused permission, a corrupt history and a
// platform without flock.
type AdmissionStore interface {
	Reserve(ctx context.Context, domain, remote string, p AdmissionPolicy, now time.Time) (id string, err error)
	Complete(ctx context.Context, id string, o AdmissionOutcome) error
	Records(ctx context.Context, domain string) ([]AdmissionRecord, error)
}

// The guard holds the store as an admission.Store; the two interfaces
// must keep the same methods.
var (
	_ admission.Store = AdmissionStore(nil)
	_ AdmissionStore  = admission.Store(nil)
)

// Admission guard types, re-exported.
type (
	AdmissionPolicy  = admission.Policy
	AdmissionRecord  = admission.Record
	AdmissionOutcome = admission.Outcome
)

// Outcomes of an attempt, as AdmissionRecord holds them. A pending
// attempt counts as refused.
const (
	OutcomePending     = admission.Pending
	OutcomeEstablished = admission.Established
	OutcomeRefused     = admission.Refused
	OutcomeNotCounted  = admission.NotCounted
)

// ErrAdmissionRefused is the error a store's Reserve wraps when the policy
// allows no further attempt.
var ErrAdmissionRefused = admission.ErrRefused

// ErrAdmissionStoreUnusable is the error a store wraps when it cannot work
// and retrying will not help. The Redialer gives up on it.
var ErrAdmissionStoreUnusable = admission.ErrStoreUnusable

// AdmissionAllowed is the guard's decision: whether another attempt may
// start, given a domain's records, the policy and the time. Every record in
// the window counts except a not-counted one, and an established one
// unless the policy counts those: a pending or unknown outcome counts as
// refused. A record exactly a window old still counts, and one dated after
// now counts. A policy whose window is zero or negative allows nothing.
func AdmissionAllowed(records []AdmissionRecord, p AdmissionPolicy, now time.Time) bool {
	return admission.Allowed(records, p, now)
}

// DefaultAdmissionPolicy allows three refused attempts per domain an hour.
var DefaultAdmissionPolicy = admission.DefaultPolicy

// NewMemoryStore returns an in-memory admission store.
func NewMemoryStore() AdmissionStore { return &admission.Memory{} }

// NewFileStore returns an admission store in one file, shared by
// processes on one host. It uses flock, so it works on Unix systems; on
// others every attempt is refused with the store's error.
func NewFileStore(path string) AdmissionStore { return &admission.File{Path: path} }

var processStore AdmissionStore = &admission.Memory{}

func (c Config) validate() error {
	for _, d := range c.DNS {
		if !d.Is4() {
			return fmt.Errorf("burrow: DNS server %v is not an IPv4 address; the tunnel is IPv4", d)
		}
	}
	switch {
	case len(c.Remotes) == 0:
		return errors.New("burrow: Config.Remotes is empty")
	case c.RootCAs == nil:
		return errors.New("burrow: Config.RootCAs is nil; the server's certificate cannot be verified")
	case c.MSSFix > 0 && stackMTU(c, 0, true) < minMTU:
		// IPv6's larger header makes it the stricter bound, so a value
		// that passes holds over either family.
		return fmt.Errorf("burrow: Config.MSSFix %d leaves an MTU of %d over IPv6, below %d", c.MSSFix, stackMTU(c, 0, true), minMTU)
	case c.TunMTU != 0 && (c.TunMTU < 576 || c.TunMTU > 65535):
		return errors.New("burrow: Config.TunMTU must be from 576 to 65535")
	case c.PushTimeout < 0 || c.HandshakeWindow < 0 || c.ConnectTimeout < 0 || c.ConnectRetry < 0 || c.ConnectRetryCap < 0:
		return errors.New("burrow: negative timeout")
	case c.AdmissionPolicy != nil && c.AdmissionPolicy.Window <= 0:
		return fmt.Errorf("burrow: Config.AdmissionPolicy has a window of %v; the guard needs one above zero", c.AdmissionPolicy.Window)
	}
	for _, r := range c.Remotes {
		if _, _, err := splitRemote(r); err != nil {
			return err
		}
	}
	return nil
}
