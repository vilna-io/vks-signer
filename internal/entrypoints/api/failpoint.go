package api

import (
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/infrastructure/failpoint"
)

// StageCleanup is the shutdown cleanup a qualification test makes fail, to see
// the process exit non-zero after an operator's stop that would otherwise be
// clean.
const StageCleanup = "cleanup"

// failCleanup places StageCleanup after the group's tasks have returned. In the
// default build failpoint.Fail is nil, so it joins nothing into the run's result.
func failCleanup() error {
	return werr.Wrap(failpoint.Fail(StageCleanup))
}
