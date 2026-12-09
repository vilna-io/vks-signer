//nolint:testpackage // shares the package of the white-box tests in this directory
package bootstrap

import (
	"errors"
	"math"
	"runtime/debug"
	"testing"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/stretchr/testify/require"
)

// A memory limit already in force — what a deployment declares through
// GOMEMLIMIT — is not overwritten by the cgroup-derived one: ApplyRuntimeLimits
// returns with the declared value untouched.
//
//nolint:paralleltest // the memory limit is process-global state
func TestApplyRuntimeLimitsKeepsADeclaredMemoryLimit(t *testing.T) {
	const declared = 1 << 40

	previous := debug.SetMemoryLimit(declared)

	t.Cleanup(func() { debug.SetMemoryLimit(previous) })

	ApplyRuntimeLimits()

	require.Equal(t, int64(declared), debug.SetMemoryLimit(-1))
}

// The decision is a pure function so the table can say what each deployment gets
// without touching the process's memory limit: the one global every other test in
// the binary shares.
func TestChooseMemoryLimit(t *testing.T) {
	t.Parallel()

	unreadable := errors.New("cgroup read failed")

	cases := []struct {
		name      string
		current   int64
		declared  string
		detected  uint64
		failure   error
		want      int64
		wantError bool
	}{
		{name: "container", current: math.MaxInt64, detected: 1000, want: 900},
		{name: "share rounds down", current: math.MaxInt64, detected: 19, want: 17},
		{name: "declared off stays off", current: math.MaxInt64, declared: "off", detected: 1000, want: math.MaxInt64},
		{name: "declared finite stays", current: 1024, declared: "1024B", detected: 1000, want: 1024},
		{name: "a finite limit already in force stays", current: 512, detected: 1000, want: 512},
		{
			name:     "a ceiling past the signed range clamps",
			current:  math.MaxInt64,
			detected: math.MaxUint64,
			want:     math.MaxInt64,
		},
		{name: "a share of zero is refused", current: math.MaxInt64, detected: 1, want: math.MaxInt64, wantError: true},
		{name: "a zero ceiling is refused", current: math.MaxInt64, detected: 0, want: math.MaxInt64, wantError: true},
		{name: "no limit is not a fault", current: math.MaxInt64, failure: memlimit.ErrNoLimit, want: math.MaxInt64},
		{name: "no cgroup is not a fault", current: math.MaxInt64, failure: memlimit.ErrNoCgroup, want: math.MaxInt64},
		{
			name:    "unsupported is not a fault",
			current: math.MaxInt64,
			failure: memlimit.ErrCgroupsNotSupported,
			want:    math.MaxInt64,
		},
		{
			name:      "a read failure is warned",
			current:   math.MaxInt64,
			failure:   unreadable,
			want:      math.MaxInt64,
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := chooseMemoryLimit(tc.current, tc.declared, tc.detected, tc.failure)

			require.Equal(t, tc.want, got)

			if tc.wantError {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
		})
	}
}

// A declared limit must stop the cgroup read altogether: the provider is the
// side effect, and a declared "off" is the case the previous shape could not
// tell from an unset variable.
func TestConfigureRuntimeLimitsLeavesADeclaredLimitAlone(t *testing.T) {
	t.Parallel()

	configureRuntimeLimits("off", func() (uint64, error) {
		t.Error("the cgroup was read although GOMEMLIMIT was declared")

		return 0, nil
	})
}
