//nolint:testpackage // shares the package of the white-box tests in this directory.
package bootstrap

import (
	"errors"
	"math"
	"runtime/debug"
	"testing"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/stretchr/testify/require"
)

// A limit the deployment declared through GOMEMLIMIT wins, and the container's
// is not even read: a computed number quietly beating a declared one is the
// failure this guard exists for, and it is silent when it happens.
func TestMemoryLimitForKeepsADeclaredLimitAndDoesNotRead(t *testing.T) {
	t.Parallel()

	const declared = 512 << 20

	read := false

	target, err := memoryLimitFor(declared, func() (uint64, error) {
		read = true

		return 4 << 30, nil
	})

	require.NoError(t, err)
	require.Zero(t, target, "a declared memory limit was replaced by a computed one")
	require.False(t, read, "the container's limit was read even though one was already declared")
}

// With nothing declared, the container's limit is taken with headroom for what
// the soft limit does not account for.
func TestMemoryLimitForAppliesTheContainerShare(t *testing.T) {
	t.Parallel()

	granted := uint64(1) << 30

	target, err := memoryLimitFor(math.MaxInt64, func() (uint64, error) { return granted, nil })

	require.NoError(t, err)
	require.Equal(t, int64(float64(granted)*memoryLimitRatio), target)
	require.Less(t, target, int64(granted), "the whole container limit was targeted, leaving no headroom")
}

// "Nothing limits this process" is not a fault: a workstation and an
// unconstrained container both answer that way, and a warning that fires on
// every normal boot is one nobody reads when it finally matters.
func TestMemoryLimitForTreatsAnAbsentLimitAsNormal(t *testing.T) {
	t.Parallel()

	for _, absent := range []error{memlimit.ErrNoLimit, memlimit.ErrNoCgroup, memlimit.ErrCgroupsNotSupported} {
		target, err := memoryLimitFor(math.MaxInt64, func() (uint64, error) { return 0, absent })

		require.NoError(
			t,
			err,
			"%v must not be reported as a failure",
			absent,
		)
		require.Zero(t, target, absent)
	}
}

// An unreadable cgroup is a real failure and is reported as one, so it can be
// warned about rather than silently leaving the collector unbounded.
func TestMemoryLimitForReportsAnUnreadableCgroup(t *testing.T) {
	t.Parallel()

	unreadable := errors.New("mountinfo is not readable")

	target, err := memoryLimitFor(math.MaxInt64, func() (uint64, error) { return 0, unreadable })

	require.ErrorIs(t, err, unreadable)
	require.Zero(t, target)
}

// The whole call is exercised once against the real host, which proves the
// wiring rather than the rules: nothing it does may change a limit the process
// was already running under.
//
//nolint:paralleltest // the memory limit is process-wide state this test writes and restores
func TestApplyRuntimeLimitsKeepsWhatTheProcessWasRunningUnder(t *testing.T) {
	const declared = 512 << 20

	restoreMemoryLimit(t)

	debug.SetMemoryLimit(declared)

	ApplyRuntimeLimits()

	require.Equal(t, int64(declared), debug.SetMemoryLimit(-1))
}

// restoreMemoryLimit puts back whatever this process was running under, so a
// test that changes it does not change every test after it.
func restoreMemoryLimit(t *testing.T) {
	t.Helper()

	original := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(original) })
}
