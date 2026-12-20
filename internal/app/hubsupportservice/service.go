package hubsupportservice

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Manager runs the read in one unit of work.
type Manager interface {
	Do(ctx context.Context, fn func(context.Context) error) error
}

// Authorizer decides whether the principal may read.
type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}

// Repository reads what the worker recorded, or false while it has recorded
// no answer from the paired Hub.
type Repository interface {
	Get(ctx context.Context) (*pairing.HubSupport, bool, error)
}

// Params is New's argument.
type Params struct {
	Manager    Manager
	Authorizer Authorizer
	Repository Repository
}

// Service reads the Hub support record.
type Service struct {
	manager    Manager
	authorizer Authorizer
	repo       Repository

	// reportedPolicy is the issue time of the last stored policy reported as
	// undecodable, so one stored policy is logged once rather than on every
	// read.
	reportedPolicy atomic.Int64
}

func New(params Params) *Service {
	return &Service{
		manager:        params.Manager,
		authorizer:     params.Authorizer,
		repo:           params.Repository,
		reportedPolicy: atomic.Int64{},
	}
}

// Get answers under the same access as the status: any fully authenticated
// manager, never a limited session. No record is a state, not a failure: the
// Hub has not answered yet, which reads as unknown with nothing else known.
// A storage failure is an error, never unknown.
func (s *Service) Get(ctx context.Context, principal auth.Principal) (GetResp, error) {
	var (
		stored *pairing.HubSupport
		found  bool
	)

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionReadWork, nil)
		if authorizeErr != nil {
			return werr.Wrapf(authorizeErr, "authorizing the Hub support read")
		}

		var getErr error

		stored, found, getErr = s.repo.Get(ctx)
		if getErr != nil {
			return werr.Wrapf(getErr, "getting the Hub support record")
		}

		return nil
	})
	if err != nil {
		return GetResp{}, werr.Wrapf(err, "reading Hub support")
	}

	if !found {
		return unanswered(), nil
	}

	resp := answered(stored)
	resp.Policy = s.policy(ctx, stored.Policy)

	return resp, nil
}

func unanswered() GetResp {
	return GetResp{
		ReleaseVersion:    "",
		Capabilities:      nil,
		HubReleaseVersion: "",
		State:             StateUnknown,
		LatestRelease:     "",
		MinimumRelease:    "",
		SupportedUntil:    time.Time{},
		UpdateRequired:    false,
		Reason:            "",
		Detail:            "",
		ObservedAt:        time.Time{},
		Policy:            nil,
	}
}

// answered reads the record's announcement and answer. A refusal carries the
// minimum release; an admission carries the Hub's release, the latest
// release and the deadline. An admission whose state this build does not
// name is unknown and, as the contract says of unknown, has no observed_at.
func answered(stored *pairing.HubSupport) GetResp {
	resp := unanswered()
	resp.ReleaseVersion = stored.Announcement.Release.String()
	resp.Capabilities = pairing.CapabilityNames(stored.Announcement.Capabilities)

	answer := stored.Answer
	switch {
	case answer.Refusal != nil:
		resp.State = StateUpdateRequired
		resp.MinimumRelease = answer.Refusal.MinimumRelease.String()
		resp.UpdateRequired = true
		resp.Reason = string(answer.Refusal.Reason)
		resp.Detail = answer.Refusal.Detail
		resp.ObservedAt = answer.ObservedAt
	case answer.Admission != nil:
		status := answer.Admission.Status
		resp.HubReleaseVersion = answer.Admission.HubRelease.String()
		resp.State = admissionState(status.State)
		resp.LatestRelease = status.LatestRelease.String()
		resp.SupportedUntil = unixMilli(status.SupportedUntilUnixMs)
		resp.UpdateRequired = status.UpdateRequired
		resp.Reason = string(status.Reason)
		resp.Detail = status.Detail
		if resp.State != StateUnknown {
			resp.ObservedAt = answer.ObservedAt
		}
	default:
		// The repository answers exactly one of the two; a record with
		// neither says nothing about the Hub's answer and reads as none.
	}

	return resp
}

func admissionState(state support.State) string {
	switch state {
	case support.StateSupported:
		return StateSupported
	case support.StateUpdateAvailable:
		return StateUpdateAvailable
	default:
		return StateUnknown
	}
}

// policy decodes the stored policy for reading. It was verified before it
// was stored, so it is not verified again; bytes that no longer decode are
// left out of the answer rather than failing it, and reported once.
func (s *Service) policy(ctx context.Context, stored *pairing.SupportPolicy) *PolicyResp {
	if stored == nil {
		return nil
	}

	decoded, err := support.DecodePolicy(stored.Signed.Canonical)
	if err != nil {
		if s.reportedPolicy.Swap(stored.IssuedAtUnixMs) != stored.IssuedAtUnixMs {
			log.Ctx(ctx).Warn().Err(err).Int64("policy_issued_at_unix_ms", stored.IssuedAtUnixMs).
				Msg("stored Hub support policy does not decode; it is left out of the Hub support read")
		}

		return nil
	}

	lines := make([]PolicyLineResp, len(decoded.Lines))
	for i, line := range decoded.Lines {
		lines[i] = PolicyLineResp{
			Line:             line.Line.String(),
			ReleasedAt:       unixMilli(line.ReleasedAtUnixMs),
			SupportedUntil:   unixMilli(line.SupportedUntilUnixMs),
			LatestPatch:      releaseNumber(line.LatestPatch),
			MinimumPatch:     releaseNumber(line.MinimumPatch),
			MinimumPatchFrom: unixMilli(line.MinimumPatchFromUnixMs),
			Detail:           line.Detail,
		}
	}

	return &PolicyResp{IssuedAt: unixMilli(decoded.IssuedAtUnixMs), Lines: lines}
}

// unixMilli reads a moment in Unix milliseconds; zero, which the Hub's
// artifacts use for "none", reads as the zero time.
func unixMilli(value int64) time.Time {
	if value <= 0 {
		return time.Time{}
	}

	return time.UnixMilli(value).UTC()
}

// releaseNumber narrows a patch number DecodePolicy has already bounded by
// support.MaxReleaseNumber.
func releaseNumber(value uint64) int {
	return int(min(value, support.MaxReleaseNumber))
}
