package admissiontest_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/happydave/burrow"
	"github.com/happydave/burrow/admissiontest"
)

func TestMemoryStore(t *testing.T) {
	admissiontest.Run(t, func(*testing.T) func() burrow.AdmissionStore {
		s := burrow.NewMemoryStore()
		return func() burrow.AdmissionStore { return s }
	})
}

// uncounted decides without its pending records: the shape of store the
// suite exists to reject.
type uncounted struct {
	mu sync.Mutex
	rs []burrow.AdmissionRecord
	n  int
}

func (u *uncounted) Reserve(_ context.Context, domain, remote string, p burrow.AdmissionPolicy, now time.Time) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var settled []burrow.AdmissionRecord
	for _, r := range u.rs {
		if r.Domain == domain && r.Outcome != burrow.OutcomePending {
			settled = append(settled, r)
		}
	}
	if !burrow.AdmissionAllowed(settled, p, now) {
		return "", burrow.ErrAdmissionRefused
	}
	u.n++
	id := strconv.Itoa(u.n)
	u.rs = append(u.rs, burrow.AdmissionRecord{ID: id, Domain: domain, Remote: remote, Time: now, Outcome: burrow.OutcomePending})
	return id, nil
}

func (u *uncounted) Complete(_ context.Context, id string, o burrow.AdmissionOutcome) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	for i := range u.rs {
		if u.rs[i].ID == id {
			u.rs[i].Outcome = o
			return nil
		}
	}
	return errors.New("no such record")
}

func (u *uncounted) Records(_ context.Context, domain string) ([]burrow.AdmissionRecord, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []burrow.AdmissionRecord
	for _, r := range u.rs {
		if r.Domain == domain {
			out = append(out, r)
		}
	}
	return out, nil
}

// history is a store without its Reserve: each store below numbers its IDs
// in its own wrong way.
type history struct {
	mu sync.Mutex
	rs []burrow.AdmissionRecord
}

func (h *history) domain(d string) []burrow.AdmissionRecord {
	var out []burrow.AdmissionRecord
	for _, r := range h.rs {
		if r.Domain == d {
			out = append(out, r)
		}
	}
	return out
}

func (h *history) reserve(ctx context.Context, id func() int, domain, remote string, p burrow.AdmissionPolicy, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !burrow.AdmissionAllowed(h.domain(domain), p, now) {
		return "", burrow.ErrAdmissionRefused
	}
	r := burrow.AdmissionRecord{ID: strconv.Itoa(id()), Domain: domain, Remote: remote, Time: now, Outcome: burrow.OutcomePending, Window: p.Window}
	h.rs = append(h.rs, r)
	return r.ID, nil
}

func (h *history) Complete(_ context.Context, id string, o burrow.AdmissionOutcome) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.rs {
		if h.rs[i].ID == id {
			h.rs[i].Outcome = o
			return nil
		}
	}
	return errors.New("no such record")
}

func (h *history) Records(_ context.Context, domain string) ([]burrow.AdmissionRecord, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.domain(domain), nil
}

// perDomain numbers each domain's attempts from one, so two domains share
// IDs.
type perDomain struct{ *history }

func (s perDomain) Reserve(ctx context.Context, domain, remote string, p burrow.AdmissionPolicy, now time.Time) (string, error) {
	return s.reserve(ctx, func() int { return len(s.domain(domain)) + 1 }, domain, remote, p, now)
}

// perHandle numbers each handle's attempts from one, as a store that counts
// within one process would.
type perHandle struct {
	*history
	n *int // guarded by the history's lock
}

func (s perHandle) Reserve(ctx context.Context, domain, remote string, p burrow.AdmissionPolicy, now time.Time) (string, error) {
	return s.reserve(ctx, func() int { *s.n++; return *s.n }, domain, remote, p, now)
}

// hidesEstablished leaves established attempts out of Records.
type hidesEstablished struct{ burrow.AdmissionStore }

func (h hidesEstablished) Records(ctx context.Context, domain string) ([]burrow.AdmissionRecord, error) {
	rs, err := h.AdmissionStore.Records(ctx, domain)
	return slices.DeleteFunc(rs, func(r burrow.AdmissionRecord) bool { return r.Outcome == burrow.OutcomeEstablished }), err
}

// ignoresNoWindow takes a policy with no window as one that never fills, as
// a store that compares times itself would.
type ignoresNoWindow struct{ burrow.AdmissionStore }

func (s ignoresNoWindow) Reserve(ctx context.Context, domain, remote string, p burrow.AdmissionPolicy, now time.Time) (string, error) {
	if p.Window <= 0 {
		p = burrow.AdmissionPolicy{Limit: 1 << 30, Window: time.Hour}
	}
	return s.AdmissionStore.Reserve(ctx, domain, remote, p, now)
}

// TestSuiteRejectsWrongStores runs the suite on each store in a child
// process, since a failing subtest would fail this test too, and reads
// which cases failed. The memory store is the control.
func TestSuiteRejectsWrongStores(t *testing.T) {
	const env = "ADMISSIONTEST_STORE"
	// itself is a fresh history whose every handle is s.
	itself := func(s burrow.AdmissionStore) func() burrow.AdmissionStore {
		return func() burrow.AdmissionStore { return s }
	}
	stores := map[string]struct {
		fresh func() func() burrow.AdmissionStore
		want  string // the case that rejects it
	}{
		"memory":            {func() func() burrow.AdmissionStore { return itself(burrow.NewMemoryStore()) }, ""},
		"uncounted":         {func() func() burrow.AdmissionStore { return itself(&uncounted{}) }, "limit"},
		"per-domain IDs":    {func() func() burrow.AdmissionStore { return itself(perDomain{&history{}}) }, "ids"},
		"hides established": {func() func() burrow.AdmissionStore { return itself(hidesEstablished{burrow.NewMemoryStore()}) }, "complete"},
		"ignores no window": {func() func() burrow.AdmissionStore { return itself(ignoresNoWindow{burrow.NewMemoryStore()}) }, "no_window"},
		"per-handle IDs": {func() func() burrow.AdmissionStore {
			h := &history{}
			return func() burrow.AdmissionStore { return perHandle{h, new(int)} }
		}, "ids"},
	}
	if name := os.Getenv(env); name != "" {
		admissiontest.Run(t, func(*testing.T) func() burrow.AdmissionStore {
			return stores[name].fresh()
		})
		return
	}
	for name, st := range stores {
		t.Run(name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSuiteRejectsWrongStores$", "-test.v")
			cmd.Env = append(os.Environ(), env+"="+name)
			out, err := cmd.CombinedOutput()
			var failed []string
			passed := 0
			for _, l := range strings.Split(string(out), "\n") {
				l = strings.TrimSpace(l)
				if f, ok := strings.CutPrefix(l, "--- FAIL: TestSuiteRejectsWrongStores/"); ok {
					failed = append(failed, strings.Fields(f)[0])
				}
				if strings.HasPrefix(l, "--- PASS: TestSuiteRejectsWrongStores/") {
					passed++
				}
			}
			switch {
			case st.want == "" && (err != nil || len(failed) > 0 || passed == 0):
				t.Fatalf("the suite gave %v with %d cases passed and %q failed, want a pass:\n%s", err, passed, failed, out)
			case st.want != "" && (err == nil || !slices.Contains(failed, st.want)):
				t.Fatalf("the suite gave %v with the cases %q failed, want %q among them:\n%s", err, failed, st.want, out)
			}
		})
	}
}
