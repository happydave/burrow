//go:build !unix

package admission

import (
	"context"
	"os"
)

// flock is unavailable here, so the file store refuses rather than share a
// history it cannot lock.
func flock(context.Context, *os.File) (func(), error) { return nil, ErrFileStoreUnsupported }
