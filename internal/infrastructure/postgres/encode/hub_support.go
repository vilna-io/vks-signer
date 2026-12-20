package encode

import (
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// The hub_support.state values. The two admission states mirror
// support.State; update_required is a refusal, which has no status of its own.
const (
	SupportStateSupported       = "supported"
	SupportStateUpdateAvailable = "update_available"
	SupportStateUpdateRequired  = "update_required"
)

var nullText = pgtype.Text{String: "", Valid: false}

// HubSupportAnswer encodes an announcement and an answer for the upsert. The
// columns of the kind of answer not given are NULL, which is what makes the
// row describe exactly the last answer. An answer of neither or both kinds,
// or an admission whose state this build does not name, is a programming
// error of the caller: the worker builds answers only from what it verified.
func (*Encoder) HubSupportAnswer(
	hubID ids.HubID,
	announcement pairing.Announcement,
	answer pairing.SupportAnswer,
) (sqlc.HubSupportRecordAnswerParams, error) {
	params := sqlc.HubSupportRecordAnswerParams{
		HubID:                 hubID.UUID(),
		AnnouncedRelease:      announcement.Release.String(),
		AnnouncedCapabilities: capabilityNames(announcement.Capabilities),
		HubRelease:            nullText,
		State:                 "",
		LatestRelease:         nullText,
		MinimumRelease:        nullText,
		SupportedUntilUnixMs:  pgtype.Int8{Int64: 0, Valid: false},
		UpdateRequired:        pgtype.Bool{Bool: false, Valid: false},
		Reason:                "",
		Detail:                "",
		ObservedAtUnixMs:      answer.ObservedAt.UnixMilli(),
	}

	switch {
	case answer.Admission != nil && answer.Refusal == nil:
		state, err := admissionState(answer.Admission.Status.State)
		if err != nil {
			return params, err
		}

		status := answer.Admission.Status
		params.State = state
		params.HubRelease = pgconv.Text(answer.Admission.HubRelease.String())
		params.LatestRelease = pgconv.Text(status.LatestRelease.String())
		params.SupportedUntilUnixMs = pgconv.Int8(status.SupportedUntilUnixMs)
		params.UpdateRequired = pgtype.Bool{Bool: status.UpdateRequired, Valid: true}
		params.Reason = string(status.Reason)
		params.Detail = status.Detail
	case answer.Refusal != nil && answer.Admission == nil:
		params.State = SupportStateUpdateRequired
		params.MinimumRelease = pgconv.Text(answer.Refusal.MinimumRelease.String())
		params.Reason = string(answer.Refusal.Reason)
		params.Detail = answer.Refusal.Detail
	default:
		return params, werr.Wrapf(errorz.BackendFailure, "a Hub support answer must be an admission or a refusal")
	}

	return params, nil
}

// HubSupportPolicy encodes a verified policy for its conditional update.
func (*Encoder) HubSupportPolicy(hubID ids.HubID, policy pairing.SupportPolicy) sqlc.HubSupportRecordPolicyParams {
	return sqlc.HubSupportRecordPolicyParams{
		HubID:                hubID.UUID(),
		PolicyBytes:          policy.Signed.Canonical,
		PolicySignature:      policy.Signed.IdentitySignature,
		PolicyIssuedAtUnixMs: pgconv.Int8(policy.IssuedAtUnixMs),
	}
}

func admissionState(state support.State) (string, error) {
	switch state {
	case support.StateSupported:
		return SupportStateSupported, nil
	case support.StateUpdateAvailable:
		return SupportStateUpdateAvailable, nil
	default:
		return "", werr.Wrapf(errorz.BackendFailure, "unknown Hub support state %d", uint64(state))
	}
}

// capabilityNames is never nil: the column is NOT NULL, and an announcement
// without capabilities is the empty array, not an absent one.
func capabilityNames(capabilities []support.Capability) []string {
	names := make([]string, len(capabilities))
	for i, capability := range capabilities {
		names[i] = string(capability)
	}

	return names
}
