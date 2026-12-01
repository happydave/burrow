package api

import (
	"net/netip"
	"time"
)

// EventKind classifies an Event.
type EventKind string

// Event kinds.
const (
	EventRetransmit            EventKind = "retransmit"
	EventPacketDropped         EventKind = "packet dropped"
	EventStageEntered          EventKind = "stage entered"
	EventStageCompleted        EventKind = "stage completed"
	EventControlMessage        EventKind = "control message received"
	EventUnknownMessage        EventKind = "unknown control message"
	EventRemoteChosen          EventKind = "remote chosen"
	EventFailover              EventKind = "failover"
	EventRenegotiationStarted  EventKind = "renegotiation started"
	EventRenegotiationFinished EventKind = "renegotiation finished"
	EventKeyTransition         EventKind = "key transition"
	EventCounters              EventKind = "counters"
	EventEnded                 EventKind = "ended"
	// A Supervisor's own events.
	EventConnected      EventKind = "connected"
	EventDisconnected   EventKind = "disconnected"
	EventAddressChanged EventKind = "address changed"
	EventAttemptFailed  EventKind = "attempt failed"
)

// Event is one thing that happened in a connection, for observers. Fields
// not meaningful for a kind are zero.
type Event struct {
	Kind     EventKind
	Time     time.Time // from the connection's clock
	Stage    Stage
	KeyID    uint8
	PacketID uint32
	Reason   string // why a packet was dropped, or the message text
	// Lost is how many events were dropped, for a slow subscriber, since
	// the last one it received.
	Lost int
	// Counters is the tunnel's counters, by name, on a counters event.
	Counters map[string]int64
	// Local is the tunnel's pushed address on a connected or address
	// changed event, and PrevLocal the one before it on address changed.
	Local, PrevLocal netip.Addr
	// Remote is the server on a connected event.
	Remote netip.AddrPort
	// Err is why a tunnel ended on disconnected (nil after Close), or why
	// an attempt failed on attempt failed.
	Err error
	// Wait is the backoff before the next attempt, on attempt failed.
	Wait time.Duration
}
