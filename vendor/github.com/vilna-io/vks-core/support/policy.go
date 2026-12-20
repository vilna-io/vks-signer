package support

import (
	"fmt"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	// PolicyVersion is the only Policy.Version this build accepts.
	PolicyVersion uint64 = 1

	// MaxPolicyLines is the most minor lines one policy may list.
	MaxPolicyLines = 64

	// MaxDetailBytes is the longest policy text for a reason, in bytes.
	MaxDetailBytes = 256

	// MaxReasonBytes is the longest reason, in bytes.
	MaxReasonBytes = 64
)

// State is the support state an admitted signer is told.
type State uint64

// The support states.
const (
	// StateSupported means the signer runs the newest release the policy
	// knows, or a newer one.
	StateSupported State = 1

	// StateUpdateAvailable means the policy knows a newer release.
	StateUpdateAvailable State = 2
)

// Reason names why a release is refused, or why an admitted release must
// update. The vocabulary is open: a receiver may meet a reason this build does
// not name. The constructors refuse a reason longer than MaxReasonBytes or
// that is not valid UTF-8; Verify does not re-check it.
type Reason string

// The reasons. A refusing Verdict carries ReasonLineUnknown,
// ReasonLineExpired or ReasonPatchRequired; an admitted Status carries
// ReasonPatchRequired while a mandatory patch is pending and ReasonNone
// otherwise.
const (
	ReasonNone          Reason = ""
	ReasonLineExpired   Reason = "line_expired"
	ReasonLineUnknown   Reason = "line_unknown"
	ReasonPatchRequired Reason = "patch_required"
)

// Status is what an admitted signer is told, as Evaluate produces it; a status
// received from a peer may carry any reason. Reason is ReasonPatchRequired,
// with UpdateRequired set, while a mandatory patch is pending, and ReasonNone
// otherwise: a line that only has a deadline sets SupportedUntilUnixMs and
// Detail but no reason.
type Status struct {
	State                State
	LatestRelease        Release // newest release the policy knows, or the evaluated one if newer
	SupportedUntilUnixMs int64   // 0: no deadline
	UpdateRequired       bool    // a mandatory patch is pending
	Reason               Reason
	Detail               string // the line's policy text, at most 256 bytes; empty when there is neither a deadline nor a pending patch
}

// PolicyLine is the support of one minor line.
type PolicyLine struct {
	Line                   Line
	LatestPatch            uint64
	ReleasedAtUnixMs       int64
	SupportedUntilUnixMs   int64 // 0 on the newest line
	MinimumPatch           uint64
	MinimumPatchFromUnixMs int64 // when MinimumPatch starts to be enforced
	Detail                 string
}

// Policy is the support policy a hub publishes: the minor lines it accepts
// and until when. It is a compatibility mechanism, never a source of trust.
type Policy struct {
	Version           uint64 // PolicyVersion
	HubID             uuid.UUID
	IssuedAtUnixMs    int64
	Lines             []PolicyLine // ascending by Line, unique, at least one, at most 64
	IdentitySignature []byte
}

// Verdict is the result of evaluating a release against a policy.
type Verdict struct {
	Admitted bool
	Status   Status // meaningful when Admitted
	// MinimumRelease, meaningful when refused, is the oldest release the
	// policy accepts now on the refused release's own line or a newer one:
	// it never points to an older line. Its patch is the line's minimum
	// patch once that minimum is enforced, else 0. On a policy that passed
	// Validate it is never the zero release.
	MinimumRelease Release
	Reason         Reason // set only on a refusal
	Detail         string // set only on a refusal
}

// Validate checks the shape of the policy. It does not check the signature.
func (p *Policy) Validate() error {
	if p.Version != PolicyVersion {
		return fmt.Errorf("%w: policy version %d, want %d", ErrInvalid, p.Version, PolicyVersion)
	}

	if p.HubID == uuid.Nil {
		return fmt.Errorf("%w: policy has no hub id", ErrInvalid)
	}

	if p.IssuedAtUnixMs <= 0 {
		return fmt.Errorf("%w: policy issue time %d is not positive", ErrInvalid, p.IssuedAtUnixMs)
	}

	if len(p.Lines) == 0 {
		return fmt.Errorf("%w: policy has no lines", ErrInvalid)
	}

	if len(p.Lines) > MaxPolicyLines {
		return fmt.Errorf("%w: %d policy lines exceed the limit of %d", ErrInvalid, len(p.Lines), MaxPolicyLines)
	}

	for i := range p.Lines {
		err := p.validateLine(i)
		if err != nil {
			return err
		}
	}

	return nil
}

// Evaluate decides whether release is admitted at nowUnixMs. It expects a
// policy that passed Validate; on any other policy it does not panic, and a
// policy without lines refuses every release as ReasonLineUnknown.
//
// The rules, in order: a line newer than every policy line is supported; a
// line the policy does not list is refused; a line at or past its deadline is
// refused; a patch below the line's minimum is refused once that minimum is
// enforced; anything else is admitted.
func (p *Policy) Evaluate(release Release, nowUnixMs int64) Verdict {
	if len(p.Lines) == 0 {
		return refusal(ReasonLineUnknown, "", Release{Major: 0, Minor: 0, Patch: 0})
	}

	newest := p.Lines[len(p.Lines)-1]
	if release.Line().Compare(newest.Line) > 0 {
		return admission(Status{
			State:                StateSupported,
			LatestRelease:        release,
			SupportedUntilUnixMs: 0,
			UpdateRequired:       false,
			Reason:               ReasonNone,
			Detail:               "",
		})
	}

	line, ok := p.line(release.Line())

	switch {
	case !ok:
		return refusal(ReasonLineUnknown, "", p.minimumRelease(release.Line(), nowUnixMs))
	case line.expired(nowUnixMs):
		return refusal(ReasonLineExpired, line.Detail, p.minimumRelease(release.Line(), nowUnixMs))
	case line.patchEnforced(release.Patch, nowUnixMs):
		return refusal(ReasonPatchRequired, line.Detail, p.minimumRelease(release.Line(), nowUnixMs))
	default:
		latest := Release{Major: newest.Line.Major, Minor: newest.Line.Minor, Patch: newest.LatestPatch}

		return admission(line.status(release, latest))
	}
}

// validateLine checks line i and its place: after the line before it, and
// with a deadline unless it is the newest line.
func (p *Policy) validateLine(i int) error {
	line := p.Lines[i]
	if i > 0 && p.Lines[i-1].Line.Compare(line.Line) >= 0 {
		return fmt.Errorf("%w: policy line %s is not after %s", ErrInvalid, line.Line, p.Lines[i-1].Line)
	}

	newest := i == len(p.Lines)-1
	if newest && line.SupportedUntilUnixMs != 0 {
		return fmt.Errorf("%w: newest policy line %s has a deadline", ErrInvalid, line.Line)
	}

	if !newest && line.SupportedUntilUnixMs == 0 {
		return fmt.Errorf("%w: older policy line %s has no deadline", ErrInvalid, line.Line)
	}

	return line.validate()
}

// validate checks the fields of one line that do not depend on its place.
func (l PolicyLine) validate() error {
	if l.Line.Major > MaxReleaseNumber || l.Line.Minor > MaxReleaseNumber ||
		l.LatestPatch > MaxReleaseNumber || l.MinimumPatch > MaxReleaseNumber {
		return fmt.Errorf("%w: policy line %s has a number above %d", ErrInvalid, l.Line, MaxReleaseNumber)
	}

	if l.MinimumPatch > l.LatestPatch {
		return fmt.Errorf("%w: policy line %s: minimum patch %d is above latest patch %d",
			ErrInvalid, l.Line, l.MinimumPatch, l.LatestPatch)
	}

	if len(l.Detail) > MaxDetailBytes {
		return fmt.Errorf("%w: policy line %s: detail is longer than %d bytes", ErrInvalid, l.Line, MaxDetailBytes)
	}

	if !utf8.ValidString(l.Detail) {
		return fmt.Errorf("%w: policy line %s: detail is not valid UTF-8", ErrInvalid, l.Line)
	}

	return l.validateTimes()
}

// validateTimes refuses timestamps that mean nothing: a release time that
// is not positive, a negative deadline, a minimum patch without the moment
// it is enforced from, and that moment without a minimum patch.
func (l PolicyLine) validateTimes() error {
	if l.ReleasedAtUnixMs <= 0 {
		return fmt.Errorf("%w: policy line %s: release time %d is not positive", ErrInvalid, l.Line, l.ReleasedAtUnixMs)
	}

	if l.SupportedUntilUnixMs < 0 {
		return fmt.Errorf("%w: policy line %s: deadline %d is negative", ErrInvalid, l.Line, l.SupportedUntilUnixMs)
	}

	if l.MinimumPatch > 0 && l.MinimumPatchFromUnixMs <= 0 {
		return fmt.Errorf("%w: policy line %s: minimum patch has no positive enforcement time", ErrInvalid, l.Line)
	}

	if l.MinimumPatch == 0 && l.MinimumPatchFromUnixMs != 0 {
		return fmt.Errorf("%w: policy line %s: enforcement time without a minimum patch", ErrInvalid, l.Line)
	}

	return nil
}

// status is what an admitted release on line l is told; latest is the
// policy's newest release.
func (l PolicyLine) status(release, latest Release) Status {
	status := Status{
		State:                StateSupported,
		LatestRelease:        latest,
		SupportedUntilUnixMs: l.SupportedUntilUnixMs,
		UpdateRequired:       false,
		Reason:               ReasonNone,
		Detail:               "",
	}

	// A signer may run a patch the policy does not know yet: the latest
	// release it is told is never older than its own.
	if latest.Compare(release) > 0 {
		status.State = StateUpdateAvailable
	} else {
		status.LatestRelease = release
	}

	switch {
	case release.Patch < l.MinimumPatch:
		status.UpdateRequired = true
		status.Reason = ReasonPatchRequired
		status.Detail = l.Detail

		if status.SupportedUntilUnixMs == 0 || l.MinimumPatchFromUnixMs < status.SupportedUntilUnixMs {
			status.SupportedUntilUnixMs = l.MinimumPatchFromUnixMs
		}
	case l.SupportedUntilUnixMs != 0:
		status.Detail = l.Detail
	default:
	}

	return status
}

func (p *Policy) line(want Line) (PolicyLine, bool) {
	for _, line := range p.Lines {
		if line.Line == want {
			return line, true
		}
	}

	return PolicyLine{
		Line:                   Line{Major: 0, Minor: 0},
		LatestPatch:            0,
		ReleasedAtUnixMs:       0,
		SupportedUntilUnixMs:   0,
		MinimumPatch:           0,
		MinimumPatchFromUnixMs: 0,
		Detail:                 "",
	}, false
}

// minimumRelease is the oldest release the policy accepts at nowUnixMs on
// line from or a newer line. On a policy that passed Validate it is never the
// zero release: a refused release's line is not newer than the newest line,
// which has no deadline and never expires, and line 0.0 yields 0.0.0 only while
// it is unexpired without an enforced patch, when it refuses no 0.0 release.
func (p *Policy) minimumRelease(from Line, nowUnixMs int64) Release {
	for _, line := range p.Lines {
		if line.Line.Compare(from) < 0 || line.expired(nowUnixMs) {
			continue
		}

		minimum := Release{Major: line.Line.Major, Minor: line.Line.Minor, Patch: 0}
		if line.patchEnforced(0, nowUnixMs) {
			minimum.Patch = line.MinimumPatch
		}

		return minimum
	}

	return Release{Major: 0, Minor: 0, Patch: 0}
}

func (l PolicyLine) expired(nowUnixMs int64) bool {
	return l.SupportedUntilUnixMs != 0 && nowUnixMs >= l.SupportedUntilUnixMs
}

func (l PolicyLine) patchEnforced(patch uint64, nowUnixMs int64) bool {
	return patch < l.MinimumPatch && nowUnixMs >= l.MinimumPatchFromUnixMs
}

func admission(status Status) Verdict {
	return Verdict{
		Admitted:       true,
		Status:         status,
		MinimumRelease: Release{Major: 0, Minor: 0, Patch: 0},
		Reason:         ReasonNone,
		Detail:         "",
	}
}

func refusal(reason Reason, detail string, minimum Release) Verdict {
	return Verdict{
		Admitted: false,
		Status: Status{
			State:                0,
			LatestRelease:        Release{Major: 0, Minor: 0, Patch: 0},
			SupportedUntilUnixMs: 0,
			UpdateRequired:       false,
			Reason:               ReasonNone,
			Detail:               "",
		},
		MinimumRelease: minimum,
		Reason:         reason,
		Detail:         detail,
	}
}
