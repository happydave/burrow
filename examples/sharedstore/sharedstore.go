// Package sharedstore is an example burrow.AdmissionStore for hosts that
// share one source address: a Coordinator keeps every history behind HTTP,
// and each host's Client reserves through it, so the hosts stay under the
// server's ban together.
//
// It shows the contract's shape and is not a production store. It has no
// authentication and no TLS, and a restarted Coordinator forgets the
// history, which a real store must not: a forgotten refusal is an attempt
// the server still counts. A client also sets how long its records are
// kept, through the policy window it sends; a real coordinator caps that
// or knows its clients. The Coordinator does check the time a client sends:
// one too old would be dropped at once and never count, and one far ahead
// would hold its domain until that time had passed.
package sharedstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/happydave/burrow"
)

// keepFor is the least time the Coordinator keeps a record; one reserved
// under a longer window is kept for that window.
const keepFor = 24 * time.Hour

// maxAhead is how far ahead of the Coordinator's clock a reservation's time
// may be.
const maxAhead = time.Hour

// requestTimeout bounds a request by a Client with no HTTP client of its
// own.
var requestTimeout = 10 * time.Second

// maxBody bounds a request or response body.
const maxBody = 1 << 20

type reserveRequest struct {
	Domain string                 `json:"domain"`
	Remote string                 `json:"remote"`
	Policy burrow.AdmissionPolicy `json:"policy"`
	Now    time.Time              `json:"now"`
}

type completeRequest struct {
	ID      string                  `json:"id"`
	Outcome burrow.AdmissionOutcome `json:"outcome"`
}

type reserveResponse struct {
	ID string `json:"id"`
}

// Coordinator is an http.Handler holding the histories of every client
// that calls it. It serves POST /reserve, POST /complete and
// GET /records?domain=.
type Coordinator struct {
	mu      sync.Mutex
	records []burrow.AdmissionRecord
}

func (c *Coordinator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/reserve":
		var req reserveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if age := time.Since(req.Now); age > max(keepFor, req.Policy.Window) || age < -maxAhead {
			http.Error(w, fmt.Sprintf("now is %v, too far from the coordinator's clock", req.Now), http.StatusBadRequest)
			return
		}
		id, ok := c.reserve(req)
		if !ok {
			http.Error(w, "refused by policy", http.StatusConflict)
			return
		}
		writeJSON(w, reserveResponse{ID: id})
	case r.Method == http.MethodPost && r.URL.Path == "/complete":
		var req completeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req.Outcome {
		case burrow.OutcomeEstablished, burrow.OutcomeRefused, burrow.OutcomeNotCounted:
		default:
			// An outcome the guard does not define is refused, not stored.
			http.Error(w, fmt.Sprintf("unknown outcome %q", req.Outcome), http.StatusBadRequest)
			return
		}
		if !c.complete(req) {
			http.Error(w, "no record "+req.ID, http.StatusNotFound)
		}
	case r.Method == http.MethodGet && r.URL.Path == "/records":
		writeJSON(w, c.domain(r.URL.Query().Get("domain")))
	default:
		http.NotFound(w, r)
	}
}

// reserve is the contract's atomic step: the decision and the new record
// under one lock.
func (c *Coordinator) reserve(req reserveRequest) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	kept := c.records[:0]
	for _, r := range c.records {
		if now.Sub(r.Time) <= max(keepFor, r.Window) {
			kept = append(kept, r)
		}
	}
	c.records = kept
	if !burrow.AdmissionAllowed(c.filter(req.Domain), req.Policy, req.Now) {
		return "", false
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	c.records = append(c.records, burrow.AdmissionRecord{
		ID: id, Domain: req.Domain, Remote: req.Remote, Time: req.Now, Outcome: burrow.OutcomePending, Window: req.Policy.Window,
	})
	return id, true
}

func (c *Coordinator) complete(req completeRequest) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.records {
		if c.records[i].ID == req.ID {
			c.records[i].Outcome = req.Outcome
			return true
		}
	}
	return false
}

func (c *Coordinator) domain(d string) []burrow.AdmissionRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.filter(d)
}

func (c *Coordinator) filter(d string) []burrow.AdmissionRecord {
	out := make([]burrow.AdmissionRecord, 0)
	for _, r := range c.records {
		if r.Domain == d {
			out = append(out, r)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Client is a burrow.AdmissionStore kept by the Coordinator at URL.
type Client struct {
	URL string
	// HTTP makes the requests; nil means a client that gives up on a request
	// after 10 seconds.
	HTTP *http.Client
}

var _ burrow.AdmissionStore = (*Client)(nil)

func (c *Client) Reserve(ctx context.Context, domain, remote string, p burrow.AdmissionPolicy, now time.Time) (string, error) {
	var resp reserveResponse
	err := c.do(ctx, http.MethodPost, "/reserve", reserveRequest{Domain: domain, Remote: remote, Policy: p, Now: now}, &resp)
	if err != nil {
		return "", err
	}
	if resp.ID == "" {
		return "", errors.New("sharedstore: the coordinator returned no ID")
	}
	return resp.ID, nil
}

func (c *Client) Complete(ctx context.Context, id string, o burrow.AdmissionOutcome) error {
	return c.do(ctx, http.MethodPost, "/complete", completeRequest{ID: id, Outcome: o}, nil)
}

func (c *Client) Records(ctx context.Context, domain string) ([]burrow.AdmissionRecord, error) {
	var rs []burrow.AdmissionRecord
	err := c.do(ctx, http.MethodGet, "/records?domain="+url.QueryEscape(domain), nil, &rs)
	return rs, err
}

// do sends body as JSON, if any, and decodes the reply into out, if any.
// A 409 is a policy refusal.
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, rd)
	if err != nil {
		return err
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: requestTimeout}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("sharedstore: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("sharedstore: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusConflict:
		return fmt.Errorf("%w: %s", burrow.ErrAdmissionRefused, bytes.TrimSpace(data))
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("sharedstore: %s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(data))
	case out != nil:
		return json.Unmarshal(data, out)
	}
	return nil
}
