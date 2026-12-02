package bootstrap

import (
	"errors"
	"math"
	"runtime"
	"runtime/debug"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/rs/zerolog/log"
)

// memoryLimitRatio is the share of the container's memory limit this process
// lets the Go runtime target. The remainder is headroom for what the soft
// limit does not account for — the binary itself and anything mapped outside
// the Go heap — which the collector would otherwise spend before the kernel's
// hard limit is reached. It is the library's own default, kept for its stated
// reason: 10% is the headroom for memory sources the Go runtime is unaware of.
const memoryLimitRatio = 0.9

// ApplyRuntimeLimits tells the Go runtime what the container granted it and
// logs both limits as they actually apply.
// Call it immediately after the build-info banner: until the memory limit is
// set the collector targets roughly twice the live heap whatever the container
// was given, and every allocation below this line happens under whichever
// value is in force.
//
// Reading the cgroup limit is the library's job and the reason the dependency
// is here; everything else memoryLimitFor below does itself. Declining the
// library's own SetGoMemLimit* entry points is the deliberate half of that:
// each of them reads AUTOMEMLIMIT and AUTOMEMLIMIT_EXPERIMENT after any option
// it was handed and overrides them — a ratio nobody here would tune, and an
// "off" that silently removes the very ceiling this call exists to set.
//
// The failure is warned, never returned: an unset ceiling is riskier rather
// than wrong, and this step runs before the probe server listens, so a
// returned failure would kill the process where nothing can yet report why.
//
// Only the memory half is applied. Since Go 1.25 the runtime reads the cgroup
// CPU limit itself and keeps GOMAXPROCS current as that limit changes; setting
// it by hand would replace that with a value frozen at startup.
func ApplyRuntimeLimits() {
	target, unreadable := memoryLimitFor(debug.SetMemoryLimit(-1), memlimit.FromCgroup)
	if target != 0 {
		debug.SetMemoryLimit(target)
	}

	if unreadable != nil {
		log.Warn().Err(unreadable).Msg("cgroup memory limit unreadable, leaving the runtime's default")
	}

	// Read back from the runtime rather than echoed from what was asked for,
	// and logged even when nothing was applied: an absent limit is the
	// runtime's math.MaxInt64.
	log.Info().
		Int64("memory_limit_bytes", debug.SetMemoryLimit(-1)).
		Int("gomaxprocs", runtime.GOMAXPROCS(0)).
		Msg("runtime limits in force")
}

// memoryLimitFor decides what this process should target, given the limit
// already in force and a way to read the container's. It returns the limit to
// set — zero meaning "leave what is in force" — and the failure worth warning
// about.
//
// The decision is separated from the two global side effects around it because
// it is the part with rules: a declared limit wins and the cgroup is not even
// read, an absent cgroup is not a fault, and the share is a constant this file
// owns rather than the library's ApplyRatio.
func memoryLimitFor(current int64, readCgroup func() (uint64, error)) (int64, error) {
	// A limit the deployment declared through GOMEMLIMIT is already in force
	// by the time this runs, and is not this code's to overwrite: a computed
	// number quietly beating a declared one is its own class of defect.
	if current != math.MaxInt64 {
		return 0, nil
	}

	limit, err := readCgroup()
	if err != nil {
		// Three ways of saying "nothing limits this process", none of them a
		// fault: a workstation and an unconstrained container both land here,
		// and the process cannot tell which one it is in. Warning on them
		// would fire on every local run and every run of this repository's own
		// gate — and a warning that fires on a normal boot is one nobody reads
		// when it finally matters.
		if errors.Is(err, memlimit.ErrNoLimit) ||
			errors.Is(err, memlimit.ErrNoCgroup) ||
			errors.Is(err, memlimit.ErrCgroupsNotSupported) {
			return 0, nil
		}

		return 0, err
	}

	// The share is spelled here rather than taken from the library's
	// ApplyRatio, whose whole body is this multiplication behind a closure. The
	// clamp is the one case the conversion cannot carry: a limit wider than the
	// signed type, which no container grants and which the runtime already
	// treats as no limit.
	share := uint64(float64(limit) * memoryLimitRatio)

	return int64(min(share, uint64(math.MaxInt64))), nil
}
