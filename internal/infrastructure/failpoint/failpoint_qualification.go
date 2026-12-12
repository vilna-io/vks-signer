//go:build qualification

package failpoint

import (
	"errors"
	"os"
)

// failingStage is read once, before any stage can be reached, from the process's
// own arguments: the harness that built this binary with -tags qualification
// passes it on the command line, never through the environment.
//
//nolint:gochecknoglobals // one process-lifetime read of the qualification-only flag
var failingStage = failStage(os.Args[1:])

// errCleanupFailed is the failure an armed Fail returns.
var errCleanupFailed = errors.New("failpoint: the cleanup was made to fail")

// Fail returns an error when stage is the one --fail-at armed: a cleanup that
// failed, with the process otherwise running as it would.
func Fail(stage string) error {
	if failingStage == "" || failingStage != stage {
		return nil
	}

	return errCleanupFailed
}
