package session

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/happydave/burrow/internal/admission"
	"github.com/happydave/burrow/internal/api"
	"github.com/happydave/burrow/internal/fakeserver"
)

// blockingStore's Reserve waits for its context to end, or for release.
type blockingStore struct {
	admission.Memory
	completed chan struct{}
	release   chan struct{}
}

func (b *blockingStore) Reserve(ctx context.Context, _, _ string, _ admission.Policy, _ time.Time) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-b.release:
		return "", errors.New("released by the test")
	}
}

func (b *blockingStore) Complete(context.Context, string, admission.Outcome) error {
	close(b.completed)
	return nil
}

func TestBlockedReserveEndsWithTheAttempt(t *testing.T) {
	srv := fakeserver.StartSilent(t)
	cfg := silentConfig(srv)
	store := &blockingStore{completed: make(chan struct{}), release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(store.release) })
	t.Cleanup(unblock)
	cfg.Guard = &Guard{Store: store, Policy: admission.DefaultPolicy}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Connect(ctx, cfg)
		done <- err
	}()
	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		unblock()
		t.Fatal("Connect still waiting on Reserve 2 s after a 200 ms deadline")
	}
	var e *api.Error
	if !errors.As(err, &e) || e.Stage != api.StageLink || e.Kind != api.KindCanceled || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want canceled at the link stage wrapping the deadline", err)
	}
	if n := srv.Resets(); n != 0 {
		t.Fatalf("the server saw %d hard resets; an unreserved attempt sends nothing", n)
	}
	select {
	case <-store.completed:
		t.Fatal("Complete was called for an attempt that was never reserved")
	default:
	}
}

// completeRecorder is a Memory store that records the context and outcome
// Complete is given.
type completeRecorder struct {
	admission.Memory
	mu       sync.Mutex
	err      error
	deadline time.Duration
	outcome  admission.Outcome
	calls    int
}

func (c *completeRecorder) Complete(ctx context.Context, id string, o admission.Outcome) error {
	c.mu.Lock()
	c.calls++
	c.err = ctx.Err()
	if d, ok := ctx.Deadline(); ok {
		c.deadline = time.Until(d)
	} else {
		c.deadline = -1
	}
	c.outcome = o
	c.mu.Unlock()
	return c.Memory.Complete(ctx, id, o)
}

func TestCompleteOutlivesTheAttempt(t *testing.T) {
	srv := fakeserver.StartSilent(t)
	cfg := silentConfig(srv)
	cfg.PushTimeout = 5 * time.Second
	store := &completeRecorder{}
	cfg.Guard = &Guard{Store: store, Policy: admission.DefaultPolicy}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := Connect(ctx, cfg); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the attempt's deadline", err)
	}
	if srv.Resets() == 0 {
		t.Fatal("the server never answered; the attempt must end after the hard reset")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.calls != 1 || store.outcome != admission.Refused {
		t.Fatalf("Complete called %d times with %q, want once with refused", store.calls, store.outcome)
	}
	if store.err != nil {
		t.Fatalf("Complete's context had already ended (%v); the outcome would be lost", store.err)
	}
	if store.deadline <= 0 || store.deadline > completeWait {
		t.Fatalf("Complete's context has %v left, want a bound of at most %v", store.deadline, completeWait)
	}
}
