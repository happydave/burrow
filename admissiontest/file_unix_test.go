//go:build unix

package admissiontest_test

import (
	"path/filepath"
	"testing"

	"github.com/happydave/burrow"
	"github.com/happydave/burrow/admissiontest"
)

func TestFileStore(t *testing.T) {
	admissiontest.Run(t, func(t *testing.T) func() burrow.AdmissionStore {
		path := filepath.Join(t.TempDir(), "attempts.json")
		return func() burrow.AdmissionStore { return burrow.NewFileStore(path) }
	})
}
