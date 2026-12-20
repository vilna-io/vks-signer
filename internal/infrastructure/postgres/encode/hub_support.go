package encode

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// The hub_support.state values. Supported and update_available mirror
// support.State, and unknown is an admission whose state this build does not
// name; update_required is a refusal, which has no status of its own.
const (
	SupportStateSupported       = "supported"
	SupportStateUpdateAvailable = "update_available"
	SupportStateUnknown         = "unknown"
	SupportStateUpdateRequired  = "update_required"
)

var nullText = pgtype.Text{String: "", Valid: false}

// HubSupportAnswer encodes an announcement and an answer for the upsert. The
// columns of the kind of answer not given are NULL, which is what makes the
// row describe exactly the last answer. An answer of neither or both kinds is
// a programming error of the caller: the worker builds answers only from what
// it verified. An admission whose state this build does not name, the zero
// value included, is stored as unknown.
//
// Every answer the signer accepted must be storable, or the API would keep
// showing the previous one. The Hub's signed artifacts admit two values the
// table cannot hold, and they are stored in a form it can: a negative deadline
// as 0, no deadline; and U+0000 in reason or detail as U+FFFD (storableText).
// ObservedAt is kept to the millisecond.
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
		ObservedAtUnixMs:      answer.ObservedAt.Truncate(time.Millisecond).UnixMilli(),
	}

	switch {
	case answer.Admission != nil && answer.Refusal == nil:
		status := answer.Admission.Status
		params.State = admissionState(status.State)
		params.HubRelease = pgconv.Text(answer.Admission.HubRelease.String())
		params.LatestRelease = pgconv.Text(status.LatestRelease.String())
		params.SupportedUntilUnixMs = pgconv.Int8(max(status.SupportedUntilUnixMs, 0))
		params.UpdateRequired = pgtype.Bool{Bool: status.UpdateRequired, Valid: true}
		params.Reason = storableText(string(status.Reason), support.MaxReasonBytes)
		params.Detail = storableText(status.Detail, support.MaxDetailBytes)
	case answer.Refusal != nil && answer.Admission == nil:
		params.State = SupportStateUpdateRequired
		params.MinimumRelease = pgconv.Text(answer.Refusal.MinimumRelease.String())
		params.Reason = storableText(string(answer.Refusal.Reason), support.MaxReasonBytes)
		params.Detail = storableText(answer.Refusal.Detail, support.MaxDetailBytes)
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

// admissionState names the stored state of an admission. The wire set of
// states only grows, so a state this build does not name is a Hub speaking a
// newer contract, and it is stored as unknown rather than refused.
func admissionState(state support.State) string {
	switch state {
	case support.StateSupported:
		return SupportStateSupported
	case support.StateUpdateAvailable:
		return SupportStateUpdateAvailable
	default:
		return SupportStateUnknown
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

// storableText replaces U+0000, which PostgreSQL text cannot hold, with
// U+FFFD. The replacement is three bytes for one, so a text that then exceeds
// limit, the column's byte CHECK, is cut back at a character boundary. The
// input is valid UTF-8 (the artifacts' validation guarantees it), so the cut
// never splits a character. A non-empty text stays non-empty.
func storableText(text string, limit int) string {
	if !strings.ContainsRune(text, 0) {
		return text
	}

	replaced := strings.ReplaceAll(text, "\x00", "\uFFFD")
	if len(replaced) <= limit {
		return replaced
	}

	cut := limit
	for cut > 0 && !utf8.RuneStart(replaced[cut]) {
		cut--
	}

	return replaced[:cut]
}
