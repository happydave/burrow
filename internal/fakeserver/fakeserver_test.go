package fakeserver

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/happydave/burrow/internal/wire"
)

// TestStopDuringAFirstPacket stops the server while it is handling a new
// client's hard reset. The long push keeps it between listing that client
// and starting its key.
func TestStopDuringAFirstPacket(t *testing.T) {
	push := Push + strings.Repeat(",", 1<<20)
	hung := 0
	const rounds = 20
	for range rounds {
		s := start(t, Options{Push: push})
		c, err := (&net.Dialer{}).DialContext(t.Context(), "udp", s.Addr())
		if err != nil {
			t.Fatal(err)
		}
		reset, err := wire.AppendControl(nil, wire.Control{Op: wire.HardResetClientV2, Session: wire.SessionID{1}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(reset); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); s.last() == nil; {
			if time.Now().After(deadline) {
				t.Fatal("the server listed no client within 5 s")
			}
		}
		stopped := make(chan struct{})
		go func() { s.stop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			hung++
		}
		_ = c.Close()
	}
	if hung > 0 {
		t.Fatalf("stop did not return within 2 s in %d of %d rounds", hung, rounds)
	}
}
