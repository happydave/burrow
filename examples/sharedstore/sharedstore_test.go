package sharedstore_test

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/happydave/burrow"
	"github.com/happydave/burrow/admissiontest"
	"github.com/happydave/burrow/examples/sharedstore"
)

func TestConformance(t *testing.T) {
	admissiontest.Run(t, func(t *testing.T) func() burrow.AdmissionStore {
		srv := httptest.NewServer(&sharedstore.Coordinator{})
		t.Cleanup(srv.Close)
		return func() burrow.AdmissionStore { return &sharedstore.Client{URL: srv.URL} }
	})
}

func TestReserveEndsWithItsContext(t *testing.T) {
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(unblock) // runs first, so Close does not wait on a held handler
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := (&sharedstore.Client{URL: srv.URL}).Reserve(ctx, "d", "192.0.2.1:1194", burrow.DefaultAdmissionPolicy, time.Now())
		done <- err
	}()
	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		unblock()
		t.Fatal("Reserve still waiting on the coordinator 2 s after a 200 ms deadline")
	}
	unblock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the context's deadline", err)
	}
}

// TestCoordinatorChecksNow: an attempt dated too far back would be dropped
// and never count, and one far ahead would hold its domain.
func TestCoordinatorChecksNow(t *testing.T) {
	srv := httptest.NewServer(&sharedstore.Coordinator{})
	t.Cleanup(srv.Close)
	c := &sharedstore.Client{URL: srv.URL}
	for i, tc := range []struct {
		ahead, window time.Duration
		ok            bool
	}{
		{30 * 24 * time.Hour, time.Hour, false},
		{61 * time.Minute, time.Hour, false},
		{59 * time.Minute, time.Hour, true},
		{-23 * time.Hour, time.Hour, true},
		{-25 * time.Hour, time.Hour, false},
		{-25 * time.Hour, 48 * time.Hour, true},
		{-49 * time.Hour, 48 * time.Hour, false},
	} {
		domain := strconv.Itoa(i)
		_, err := c.Reserve(t.Context(), domain, "192.0.2.1:1194", burrow.AdmissionPolicy{Limit: 3, Window: tc.window}, time.Now().Add(tc.ahead))
		rs, rerr := c.Records(t.Context(), domain)
		if rerr != nil {
			t.Fatal(rerr)
		}
		switch {
		case tc.ok && (err != nil || len(rs) != 1):
			t.Errorf("%v from now, window %v: %v with %d records, want it recorded", tc.ahead, tc.window, err, len(rs))
		case !tc.ok && (err == nil || !strings.Contains(err.Error(), "400") || errors.Is(err, burrow.ErrAdmissionRefused) || len(rs) != 0):
			t.Errorf("%v from now, window %v: %v with %d records, want a 400 and none", tc.ahead, tc.window, err, len(rs))
		}
		if _, err := c.Reserve(t.Context(), domain, "192.0.2.1:1194", burrow.DefaultAdmissionPolicy, time.Now()); err != nil {
			t.Errorf("%v from now, window %v: the domain's next attempt was refused: %v", tc.ahead, tc.window, err)
		}
	}
}

func TestCoordinatorRefusesAMissingNow(t *testing.T) {
	srv := httptest.NewServer(&sharedstore.Coordinator{})
	t.Cleanup(srv.Close)
	for i := range 5 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/reserve",
			strings.NewReader(`{"domain":"d","remote":"r","policy":{"Limit":3,"Window":3600000000000}}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("request %d without now: %s, want 400", i, resp.Status)
		}
	}
	if rs, err := (&sharedstore.Client{URL: srv.URL}).Records(t.Context(), "d"); err != nil || len(rs) != 0 {
		t.Errorf("records %v, %v; want none", rs, err)
	}
}

func TestCoordinatorRefusesAPolicyWithNoWindow(t *testing.T) {
	srv := httptest.NewServer(&sharedstore.Coordinator{})
	t.Cleanup(srv.Close)
	_, err := (&sharedstore.Client{URL: srv.URL}).Reserve(t.Context(), "d", "r", burrow.AdmissionPolicy{Limit: 3}, time.Now())
	if !errors.Is(err, burrow.ErrAdmissionRefused) {
		t.Fatalf("Reserve: %v, want a refusal", err)
	}
}

// TestClientsOwnLimit: with no HTTP client given, a request whose context
// has no deadline still ends. A caller's client keeps its own limits.
func TestClientsOwnLimit(t *testing.T) {
	if *sharedstore.RequestTimeout != 10*time.Second {
		t.Errorf("the limit is %v, want the documented 10 s", *sharedstore.RequestTimeout)
	}
	old := *sharedstore.RequestTimeout
	*sharedstore.RequestTimeout = 100 * time.Millisecond
	t.Cleanup(func() { *sharedstore.RequestTimeout = old })
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	coord := &sharedstore.Coordinator{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		coord.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(unblock) // runs first, so Close does not wait on a held handler
	reserve := func(c *sharedstore.Client) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := c.Reserve(context.Background(), "d", "r", burrow.DefaultAdmissionPolicy, time.Now())
			done <- err
		}()
		return done
	}
	theirs := reserve(&sharedstore.Client{URL: srv.URL, HTTP: &http.Client{}})
	select {
	case err := <-reserve(&sharedstore.Client{URL: srv.URL}):
		if err == nil || errors.Is(err, burrow.ErrAdmissionRefused) {
			t.Errorf("Reserve from a silent coordinator: %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Reserve still waiting 5 s after a 100 ms limit")
	}
	select {
	case err := <-theirs:
		t.Fatalf("a caller's own client ended early: %v", err)
	default:
	}
	unblock()
	select {
	case err := <-theirs:
		if err != nil {
			t.Errorf("a caller's own client: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the caller's own client did not finish")
	}
}

// TestNoInternalImports stands in for a separate module, where Go would
// refuse an import of burrow's internal packages at compile time.
func TestNoInternalImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		n++
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.Contains(p, "/internal/") {
				t.Errorf("%s imports %s; the example must use burrow's exported API only", e.Name(), p)
			}
		}
	}
	if n < 2 {
		t.Fatalf("checked %d files, want the package and its tests", n)
	}
}

func TestCoordinatorRefusesAnUnknownOutcome(t *testing.T) {
	srv := httptest.NewServer(&sharedstore.Coordinator{})
	t.Cleanup(srv.Close)
	c := &sharedstore.Client{URL: srv.URL}
	id, err := c.Reserve(t.Context(), "d", "192.0.2.1:1194", burrow.DefaultAdmissionPolicy, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []burrow.AdmissionOutcome{"Refused", "", burrow.OutcomePending} {
		if err := c.Complete(t.Context(), id, o); err == nil {
			t.Errorf("Complete with outcome %q succeeded", o)
		}
	}
	rs, err := c.Records(t.Context(), "d")
	if err != nil || len(rs) != 1 || rs[0].Outcome != burrow.OutcomePending {
		t.Fatalf("records %+v, %v; want the attempt still pending", rs, err)
	}
}
