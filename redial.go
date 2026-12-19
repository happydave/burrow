package burrow

import (
	"context"
	"errors"
	"time"

	"github.com/happydave/burrow/internal/admission"
)

// Backoff defaults, from the man page's connect-retry.
const (
	DefaultConnectRetry    = time.Second
	DefaultConnectRetryCap = 300 * time.Second
)

// stableFor is how long a tunnel must last for the Redialer to count it a
// success; one that ends sooner counts as a failure, so a server that drops
// every tunnel meets a growing backoff.
const stableFor = 60 * time.Second

// backoff is the wait before an attempt after failures consecutive
// failures: none for the first attempt, base for the next five, then
// doubling each time, never above maxWait (the man page's connect-retry
// rule, counted per configuration rather than per remote).
func backoff(failures int, base, maxWait time.Duration) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := base
	for i := 5; i < failures && d < maxWait; i++ {
		d *= 2
	}
	return min(d, maxWait)
}

// permanent reports whether retrying cannot fix a connect error: the
// server refused this client or its configuration, or the Config is
// invalid.
func permanent(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return true
	}
	if errors.Is(err, KindAdmissionRefused) {
		// A policy refusal passes with time, and so may any store error
		// except one the store marks as unusable.
		return errors.Is(err, admission.ErrStoreUnusable)
	}
	return errors.Is(err, KindAuthFailed) || errors.Is(err, KindCertRejected) || errors.Is(err, KindUnsupportedPush) ||
		errors.Is(err, KindHalted)
}

// Redialer keeps one configuration connected: each Next returns a new
// tunnel, after a backoff that grows with consecutive failures. Every
// attempt goes through Connect, so the admission guard sees all of them.
// A Redialer is not safe for concurrent use.
type Redialer struct {
	cfg      Config
	sleep    func(context.Context, time.Duration) error
	connect  func(context.Context, Config) (*Tunnel, error)
	failures int
	prev     *Tunnel
	// onFail, if set, hears each failed connect that will be retried, with
	// the wait before the next attempt.
	onFail func(err error, wait time.Duration)
}

// NewRedialer returns a Redialer for cfg.
func NewRedialer(cfg Config) *Redialer {
	return &Redialer{cfg: cfg, sleep: sleep, connect: Connect}
}

// sleep waits d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retry is the backoff's base and cap.
func (r *Redialer) retry() (base, maxWait time.Duration) {
	base, maxWait = r.cfg.ConnectRetry, r.cfg.ConnectRetryCap
	if base == 0 {
		base = DefaultConnectRetry
	}
	if maxWait == 0 {
		maxWait = DefaultConnectRetryCap
	}
	return base, maxWait
}

// after is what Next makes of a tunnel that has ended: the failure count it
// carries on with, the wait before its next attempt, and whether it stops
// instead, for a HALT or an AUTH_FAILED (spec notes 9). A tunnel that lasted
// under stableFor counts as a failure; a longer one resets the count.
func (r *Redialer) after(p *Tunnel) (failures int, wait time.Duration, stop bool) {
	if err := p.Err(); errors.Is(err, KindHalted) || errors.Is(err, KindAuthFailed) {
		return r.failures, 0, true
	}
	failures = 0
	if p.ended.Sub(p.established) < stableFor {
		failures = r.failures + 1
	}
	base, maxWait := r.retry()
	return failures, backoff(failures, base, maxWait), false
}

// Next returns a newly established tunnel. It closes the tunnel it
// returned last if that is still open, waits as the backoff requires, and
// connects, repeating until a tunnel is established, ctx ends, or the
// error is one retrying cannot fix (AUTH_FAILED, a rejected server
// certificate, an unsupported pushed option, a HALT, an admission store
// that cannot work, an invalid Config), which it returns. It also returns,
// without connecting, a HALT or an AUTH_FAILED that ended the previous
// tunnel.
func (r *Redialer) Next(ctx context.Context) (*Tunnel, error) {
	if p := r.prev; p != nil {
		r.prev = nil
		_ = p.Close()
		failures, _, stop := r.after(p)
		if stop {
			return nil, p.Err()
		}
		r.failures = failures
	}
	base, maxWait := r.retry()
	for {
		if d := backoff(r.failures, base, maxWait); d > 0 {
			if err := r.sleep(ctx, d); err != nil {
				return nil, &Error{Stage: StageLink, Kind: KindCanceled, Err: err}
			}
		}
		tn, err := r.connect(ctx, r.cfg)
		if err == nil {
			r.prev = tn
			return tn, nil
		}
		if permanent(err) || ctx.Err() != nil {
			return nil, err
		}
		r.failures++
		if r.onFail != nil {
			r.onFail(err, backoff(r.failures, base, maxWait))
		}
	}
}
