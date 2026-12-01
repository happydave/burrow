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
