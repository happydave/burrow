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

// TestSuiteRejectsAStoreThatDoesNotCountPending runs the suite on a broken
// store in a child process, since a failing subtest would fail this test
// too, and checks the suite failed it at the case it breaks.
func TestSuiteRejectsAStoreThatDoesNotCountPending(t *testing.T) {
	if os.Getenv("ADMISSIONTEST_BROKEN") == "1" {
		admissiontest.Run(t, func(*testing.T) func() burrow.AdmissionStore {
			s := &uncounted{}
			return func() burrow.AdmissionStore { return s }
		})
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSuiteRejectsAStoreThatDoesNotCountPending$", "-test.v")
	cmd.Env = append(os.Environ(), "ADMISSIONTEST_BROKEN=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("the suite passed a store that does not count pending records:\n%s", out)
	}
	var failed []string
	for _, l := range strings.Split(string(out), "\n") {
		if f, ok := strings.CutPrefix(strings.TrimSpace(l), "--- FAIL: TestSuiteRejectsAStoreThatDoesNotCountPending/"); ok {
			failed = append(failed, strings.Fields(f)[0])
		}
	}
	if !slices.Contains(failed, "limit") {
		t.Fatalf("failed cases %q, want limit among them:\n%s", failed, out)
	}
}
