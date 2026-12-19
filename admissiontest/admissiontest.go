// Package admissiontest checks a burrow.AdmissionStore against the
// contract on that interface, with the cases burrow's own stores pass.
package admissiontest

import (
	"context"
	"errors"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/happydave/burrow"
)

// Run runs every case as a subtest of t. fresh is called once per case, or
// per round, and creates a new, empty history; the function it returns
// opens one more handle on that history. Separate handles stand for
// separate processes or hosts, so a store shared that way must return a
// separate client from each call. An in-memory store may return itself.
//
// The cases date their attempts by the wall clock, at most 30 hours back
// and under a window that covers them, so a store that prunes against its
// own clock by each record's Window keeps them.
//
// The atomic case races eight reservations for one slot. A store whose
// check and append are separate steps can still pass it when its calls
// happen not to overlap, so the case proves atomicity only by failing.
func Run(t *testing.T, fresh func(t *testing.T) func() burrow.AdmissionStore) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { c.run(t, fresh) })
	}
}

var cases = []struct {
	name string
	run  func(*testing.T, func(*testing.T) func() burrow.AdmissionStore)
}{
	{"reserve", reserveRecordsPending},
	{"limit", limitCountsPending},
	{"domains", domainsAreIndependent},
	{"outcomes", outcomes},
	{"window", window},
	{"complete", complete},
	{"ids", idsAreUniqueAcrossDomains},
	{"records", records},
	{"handles", sharedAcrossHandles},
	{"atomic", atomicReservation},
	{"policy", decidesWithThePolicyGiven},
	{"context", doneContextAddsNothing},
	{"future", futureRecordsCount},
	{"past now", decidesAtTheNowGiven},
	{"unknown outcome", unknownOutcomeCounts},
	{"long window", longWindowIsKept},
	{"widened window", decidesWithTheWindowGiven},
	{"no window", refusesAPolicyWithNoWindow},
}

// policy is the cases' policy unless one says otherwise.
var policy = burrow.AdmissionPolicy{Limit: 3, Window: time.Hour}

const remote = "192.0.2.1:1194"

func reserve(t *testing.T, s burrow.AdmissionStore, domain string, p burrow.AdmissionPolicy, now time.Time) string {
	t.Helper()
	id, err := s.Reserve(t.Context(), domain, remote, p, now)
	if err != nil {
		t.Fatalf("Reserve in %q at %v: %v", domain, now, err)
	}
	if id == "" {
		t.Fatal("Reserve returned an empty ID")
	}
	return id
}

func completeAs(t *testing.T, s burrow.AdmissionStore, id string, o burrow.AdmissionOutcome) {
	t.Helper()
	if err := s.Complete(t.Context(), id, o); err != nil {
		t.Fatalf("Complete %s as %s: %v", id, o, err)
	}
}

func fill(t *testing.T, s burrow.AdmissionStore, domain string, p burrow.AdmissionPolicy, now time.Time, o burrow.AdmissionOutcome) {
	t.Helper()
	for range 3 {
		id := reserve(t, s, domain, p, now)
		if o != burrow.OutcomePending {
			completeAs(t, s, id, o)
		}
	}
}

func wantRefused(t *testing.T, s burrow.AdmissionStore, domain string, p burrow.AdmissionPolicy, now time.Time) {
	t.Helper()
	if _, err := s.Reserve(t.Context(), domain, remote, p, now); !errors.Is(err, burrow.ErrAdmissionRefused) {
		t.Fatalf("Reserve in %q: %v, want an error wrapping burrow.ErrAdmissionRefused", domain, err)
	}
}

func recordsOf(t *testing.T, s burrow.AdmissionStore, domain string) []burrow.AdmissionRecord {
	t.Helper()
	rs, err := s.Records(t.Context(), domain)
	if err != nil {
		t.Fatalf("Records %q: %v", domain, err)
	}
	return rs
}

func reserveRecordsPending(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	// Two hours back: a store that dates the record by its own clock is
	// caught.
	at := time.Now().Add(-2 * time.Hour)
	id := reserve(t, s, "d", policy, at)
	rs := recordsOf(t, s, "d")
	if len(rs) != 1 {
		t.Fatalf("%d records after one Reserve, want 1", len(rs))
	}
	r := rs[0]
	if r.ID != id || r.Domain != "d" || r.Remote != remote || !r.Time.Equal(at) || r.Outcome != burrow.OutcomePending {
		t.Fatalf("record %+v, want ID %s, domain d, remote %s, time %v, outcome pending", r, id, remote, at)
	}
}

func limitCountsPending(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	now := time.Now()
	fill(t, s, "d", policy, now, burrow.OutcomePending)
	wantRefused(t, s, "d", policy, now)
	if n := len(recordsOf(t, s, "d")); n != 3 {
		t.Fatalf("%d records, want 3: a refused Reserve adds none", n)
	}
}

func domainsAreIndependent(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	now := time.Now()
	fill(t, s, "a", policy, now, burrow.OutcomeRefused)
	wantRefused(t, s, "a", policy, now)
	reserve(t, s, "b", policy, now)
}

func outcomes(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	now := time.Now()
	for _, c := range []struct {
		outcome burrow.AdmissionOutcome
		p       burrow.AdmissionPolicy
		full    bool
	}{
		{burrow.OutcomeNotCounted, policy, false},
		{burrow.OutcomeEstablished, policy, false},
		{burrow.OutcomeEstablished, burrow.AdmissionPolicy{Limit: 3, Window: time.Hour, CountEstablished: true}, true},
		{burrow.OutcomeRefused, policy, true},
	} {
		s := fresh(t)()
		fill(t, s, "d", c.p, now, c.outcome)
		_, err := s.Reserve(t.Context(), "d", remote, c.p, now)
		if c.full && !errors.Is(err, burrow.ErrAdmissionRefused) {
			t.Errorf("three %s attempts under %+v: Reserve gave %v, want refused", c.outcome, c.p, err)
		}
		if !c.full && err != nil {
			t.Errorf("three %s attempts under %+v: Reserve gave %v, want room for a fourth", c.outcome, c.p, err)
		}
	}
}

func window(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	now := time.Now()
	for _, c := range []struct {
		age  time.Duration
		full bool
	}{
		{time.Hour + time.Second, false},
		{time.Hour, true}, // exactly a window old still counts
	} {
		s := fresh(t)()
		fill(t, s, "d", policy, now.Add(-c.age), burrow.OutcomeRefused)
		_, err := s.Reserve(t.Context(), "d", remote, policy, now)
		if c.full && !errors.Is(err, burrow.ErrAdmissionRefused) {
			t.Errorf("three refused attempts %v old in a one-hour window: Reserve gave %v, want refused", c.age, err)
		}
		if !c.full && err != nil {
			t.Errorf("three refused attempts %v old in a one-hour window: Reserve gave %v, want them out of the window", c.age, err)
		}
	}
}

func complete(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	now := time.Now()
	if err := s.Complete(t.Context(), "no-such-id", burrow.OutcomeRefused); err == nil {
		t.Error("Complete of an unknown ID succeeded")
	}
	want := map[string]burrow.AdmissionOutcome{}
	for _, o := range []burrow.AdmissionOutcome{burrow.OutcomeEstablished, burrow.OutcomeRefused, burrow.OutcomeNotCounted} {
		id := reserve(t, s, "d", policy, now)
		completeAs(t, s, id, o)
		want[id] = o
	}
	want[reserve(t, s, "d", policy, now)] = burrow.OutcomePending
	got := map[string]burrow.AdmissionOutcome{}
	for _, r := range recordsOf(t, s, "d") {
		got[r.ID] = r.Outcome
	}
	if !maps.Equal(got, want) {
		t.Errorf("Records gives the outcomes %v, want %v", got, want)
	}
}

// idsAreUniqueAcrossDomains: Complete is given an ID alone, so a repeated
// one would settle another domain's attempt.
func idsAreUniqueAcrossDomains(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	open := fresh(t)
	s, other := open(), open()
	now := time.Now()
	one := burrow.AdmissionPolicy{Limit: 1, Window: time.Hour}
	a := reserve(t, s, "a", one, now)
	b := reserve(t, other, "b", one, now)
	if a == b {
		t.Errorf("attempts in two domains share the ID %q", a)
	}
	completeAs(t, other, b, burrow.OutcomeNotCounted)
	wantRefused(t, s, "a", one, now)
}

func records(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	now := time.Now()
	reserve(t, s, "a", policy, now)
	reserve(t, s, "b", policy, now)
	reserve(t, s, "b", policy, now)
	for _, r := range recordsOf(t, s, "b") {
		if r.Domain != "b" {
			t.Errorf("Records(b) returned a record of domain %q", r.Domain)
		}
	}
	if n := len(recordsOf(t, s, "b")); n != 2 {
		t.Errorf("Records(b) returned %d records, want 2", n)
	}
	if n := len(recordsOf(t, s, "none")); n != 0 {
		t.Errorf("Records of an unused domain returned %d records", n)
	}
}

func sharedAcrossHandles(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	open := fresh(t)
	a, b := open(), open()
	now := time.Now()
	id := reserve(t, a, "d", policy, now)
	completeAs(t, b, id, burrow.OutcomeRefused)
	rs := recordsOf(t, a, "d")
	if len(rs) != 1 || rs[0].Outcome != burrow.OutcomeRefused {
		t.Fatalf("records through the first handle %+v, want the attempt completed through the second", rs)
	}
	reserve(t, b, "d", policy, now)
	reserve(t, a, "d", policy, now)
	wantRefused(t, b, "d", policy, now)
}

func atomicReservation(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	now := time.Now()
	for round := range 10 {
		open := fresh(t)
		seed := open()
		for range 2 {
			completeAs(t, seed, reserve(t, seed, "d", policy, now), burrow.OutcomeRefused)
		}
		handles := make([]burrow.AdmissionStore, 8)
		for i := range handles {
			handles[i] = open()
		}
		var wg sync.WaitGroup
		results := make([]error, len(handles))
		start := make(chan struct{})
		for i, h := range handles {
			wg.Go(func() {
				<-start
				_, results[i] = h.Reserve(t.Context(), "d", remote, policy, now)
			})
		}
		close(start)
		wg.Wait()
		won := 0
		for _, err := range results {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, burrow.ErrAdmissionRefused):
				t.Fatalf("round %d: Reserve failed other than by refusal: %v", round, err)
			}
		}
		if won != 1 {
			t.Fatalf("round %d: %d of 8 concurrent reservations took the one slot left", round, won)
		}
	}
}

func decidesWithThePolicyGiven(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	now := time.Now()
	one := burrow.AdmissionPolicy{Limit: 1, Window: 6 * time.Hour}
	for _, c := range []struct {
		age  time.Duration
		full bool
	}{{5 * time.Hour, true}, {7 * time.Hour, false}} {
		s := fresh(t)()
		completeAs(t, s, reserve(t, s, "d", one, now.Add(-c.age)), burrow.OutcomeRefused)
		_, err := s.Reserve(t.Context(), "d", remote, one, now)
		if c.full && !errors.Is(err, burrow.ErrAdmissionRefused) {
			t.Errorf("one refused attempt %v old under %+v: Reserve gave %v, want refused", c.age, one, err)
		}
		if !c.full && err != nil {
			t.Errorf("one refused attempt %v old under %+v: Reserve gave %v, want it out of the window", c.age, one, err)
		}
	}
}

func doneContextAddsNothing(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Reserve(ctx, "d", remote, policy, time.Now()); err == nil {
		t.Error("Reserve with a done context succeeded")
	}
	if n := len(recordsOf(t, s, "d")); n != 0 {
		t.Errorf("%d records after a Reserve with a done context, want none", n)
	}
}

func futureRecordsCount(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	now := time.Now()
	// Another host's clock runs ten minutes ahead.
	fill(t, s, "d", policy, now.Add(10*time.Minute), burrow.OutcomeRefused)
	wantRefused(t, s, "d", policy, now)
}

func decidesAtTheNowGiven(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	// Two hours back: a store deciding by its own clock sees these
	// records outside the one-hour window.
	at := time.Now().Add(-2 * time.Hour)
	fill(t, s, "d", policy, at, burrow.OutcomeRefused)
	wantRefused(t, s, "d", policy, at)
}

func unknownOutcomeCounts(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	one := burrow.AdmissionPolicy{Limit: 1, Window: time.Hour}
	now := time.Now()
	id := reserve(t, s, "d", one, now)
	// The store may refuse the outcome or keep it; either way the attempt
	// must still count.
	_ = s.Complete(t.Context(), id, burrow.AdmissionOutcome("Refused"))
	wantRefused(t, s, "d", one, now)
}

func longWindowIsKept(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	long := burrow.AdmissionPolicy{Limit: 3, Window: 48 * time.Hour}
	now := time.Now()
	fill(t, s, "d", long, now.Add(-30*time.Hour), burrow.OutcomeRefused)
	wantRefused(t, s, "d", long, now)
}

func decidesWithTheWindowGiven(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	now := time.Now()
	// Reserved under an hour's window, then decided under 48 hours: a
	// store that decides or prunes by each record's own window lets the
	// fourth through.
	fill(t, s, "d", policy, now.Add(-5*time.Hour), burrow.OutcomeRefused)
	wantRefused(t, s, "d", burrow.AdmissionPolicy{Limit: 3, Window: 48 * time.Hour}, now)
}

func refusesAPolicyWithNoWindow(t *testing.T, fresh func(*testing.T) func() burrow.AdmissionStore) {
	s := fresh(t)()
	for _, w := range []time.Duration{0, -time.Second} {
		wantRefused(t, s, "d", burrow.AdmissionPolicy{Limit: 3, Window: w}, time.Now())
	}
	if n := len(recordsOf(t, s, "d")); n != 0 {
		t.Errorf("refused attempts left %d records, want none", n)
	}
}
