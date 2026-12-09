package bootstrap

import (
	"errors"
	"math"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
)

// memoryLimitNumerator over memoryLimitDenominator — nine tenths — is the share
// of the container's memory limit this process lets the Go runtime target. The remainder is headroom for what the soft limit
// does not account for — the binary itself, and anything mapped outside the Go
// heap — which the collector would otherwise spend before the kernel's hard
// limit is reached. It is the library's own default, kept for its stated
// reason: "10% is the headroom for memory sources the Go runtime is unaware of".
const (
	memoryLimitNumerator   = 9
	memoryLimitDenominator = 10
)

// errUnusableMemoryLimit is the static cause when the cgroup reports a ceiling
// whose share rounds to nothing.
var errUnusableMemoryLimit = errors.New("cgroup memory limit is too small")

// ApplyRuntimeLimits tells the Go runtime what the container granted it and
// logs both limits as they actually apply. Call it immediately after the
// build-info banner: until the memory limit is set the collector targets
// roughly twice the live heap whatever the container was given, and every
// allocation below this line happens under whichever value is in force.
//
// One thing is the library's and it is the reason the dependency is here:
// reading the limit. FromCgroup is 441 lines of mountinfo parsing, v1/v2
// detection, hierarchy walking and a separate build for platforms with no
// cgroup at all. Everything above it this file does itself, and declining the
// library's own entry points is the deliberate half of that: every
// SetGoMemLimit* routes through one function that reads AUTOMEMLIMIT and
// AUTOMEMLIMIT_EXPERIMENT *after* any option it was handed and overrides them —
// a ratio nobody here would tune, and an "off" that silently removes the very
// ceiling this call exists to set. Neither could be declared on a config field,
// so the capability is declined rather than documented — the same
// de-environmenting gokit/zlog was adapted for.
//
// The failure is warned, never returned. The process keeps running because an
// unset ceiling is riskier rather than wrong, and it is this step that
// swallows the failure because it runs before the probe server listens or the
// logger is configured: a returned failure would kill the process where
// nothing can yet report why.
//
// Only the memory half is applied. The processor half needs no code on this
// toolchain: since Go 1.25 the runtime reads the cgroup CPU limit itself and
// keeps GOMAXPROCS current as that limit changes. Setting it by hand — the
// GOMAXPROCS environment variable, or a package whose init function calls
// runtime.GOMAXPROCS — replaces that with a value frozen at startup, which is
// why nothing here does. Reading it back is safe: a non-positive argument
// returns the current setting without marking it custom.
func ApplyRuntimeLimits() {
	// The one environment read outside internal/config, and it
	// is not configuration this code owns: GOMEMLIMIT is the Go runtime's own
	// setting, which the runtime parsed before main. Its presence is what tells
	// an explicit "off" from an unset ceiling — SetMemoryLimit(-1) returns
	// math.MaxInt64 for both, and neither the application's env binding nor the
	// runtime API can recover the difference later. An empty value counts as
	// unset, exactly as the runtime reads it.
	configureRuntimeLimits(os.Getenv("GOMEMLIMIT"), memlimit.FromCgroup)
}

// configureRuntimeLimits is ApplyRuntimeLimits with its two inputs passed in: the
// declared GOMEMLIMIT text and the cgroup reader, so a test can drive every row
// without touching the process environment or a real cgroup.
func configureRuntimeLimits(declared string, provider func() (uint64, error)) {
	current := debug.SetMemoryLimit(-1)

	// A limit the deployment declared is already in force by the time this runs,
	// and is not this code's to overwrite: a computed number quietly beating a
	// declared one is the class of defect that already cost this repository a
	// connection-pool size. The provider is not even consulted then.
	if declared == "" && current == math.MaxInt64 {
		detected, detectionErr := provider()

		chosen, err := chooseMemoryLimit(current, declared, detected, detectionErr)

		if err != nil {
			log.Warn().Err(err).Msg("cgroup memory limit unreadable, leaving the runtime's default")
		} else if chosen != current {
			debug.SetMemoryLimit(chosen)
		}
	}

	// Read back from the runtime rather than echoed from what was asked for,
	// and logged even when nothing was applied: an absent limit is the
	// runtime's math.MaxInt64, which is the same number /metrics carries for
	// the same reason.
	log.Info().
		Int64("memory_limit_bytes", debug.SetMemoryLimit(-1)).
		Int("gomaxprocs", runtime.GOMAXPROCS(0)).
		Msg("runtime limits in force")
}

// chooseMemoryLimit is the decision alone: the limit to leave in force, and a
// failure worth a warning. Three ways of saying "nothing limits this process"
// are none of them a fault — a workstation and an unconstrained container both
// land there, and the process cannot tell which one it is in. Warning on them
// would fire on every local run and every test run of this template, and a
// warning that fires on a normal boot is one nobody reads when it finally
// matters.
func chooseMemoryLimit(current int64, declared string, detected uint64, detectionErr error) (int64, error) {
	if declared != "" || current < math.MaxInt64 {
		return current, nil
	}

	if errors.Is(detectionErr, memlimit.ErrNoLimit) ||
		errors.Is(detectionErr, memlimit.ErrNoCgroup) ||
		errors.Is(detectionErr, memlimit.ErrCgroupsNotSupported) {
		return current, nil
	}

	if detectionErr != nil {
		return current, werr.Wrap(detectionErr)
	}

	// The share is spelled here rather than taken from the library's ApplyRatio,
	// whose whole body is a multiplication behind a closure and a range check on
	// a constant. Integer arithmetic keeps a ceiling near the top of the range
	// from overflowing or rounding through a float, and the clamp is the one case
	// the conversion cannot carry: a limit wider than the signed type, which no
	// container grants and which the runtime already treats as no limit.
	share := detected/memoryLimitDenominator*memoryLimitNumerator +
		detected%memoryLimitDenominator*memoryLimitNumerator/memoryLimitDenominator
	if share == 0 {
		return current, werr.Wrap(errUnusableMemoryLimit)
	}

	return int64(min(share, uint64(math.MaxInt64))), nil
}
