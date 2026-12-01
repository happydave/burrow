//go:build unix

package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// lockPoll is how often flock retries a lock another process holds.
const lockPoll = 10 * time.Millisecond

// flock takes an exclusive advisory lock on f and returns its release. It
// tries without blocking until ctx ends, so a lock held elsewhere cannot
// outlast the attempt.
func flock(ctx context.Context, f *os.File) (func(), error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return nil, err
		}
		t := time.NewTimer(lockPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, fmt.Errorf("admission: waiting for the history lock: %w", ctx.Err())
		case <-t.C:
		}
	}
}
