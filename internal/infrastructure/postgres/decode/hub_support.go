package decode

import (
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// HubSupport maps the hub_support row. The table's CHECKs keep a malformed
// row from landing; a value that still does not parse is a storage failure,
// never a guess.
func (*Decoder) HubSupport(row sqlc.HubSupport) (*pairing.HubSupport, error) {
	announcement, err := supportAnnouncement(row)
	if err != nil {
		return nil, err
	}

	answer, err := supportAnswer(row)
	if err != nil {
		return nil, err
	}

	return &pairing.HubSupport{
		HubID:        ids.HubID(row.HubID),
		Announcement: announcement,
		Answer:       answer,
		Policy:       supportPolicy(row),
	}, nil
}

func supportAnnouncement(row sqlc.HubSupport) (pairing.Announcement, error) {
	release, err := storedRelease("announced_release", row.AnnouncedRelease)
	if err != nil {
		return pairing.Announcement{}, err
	}

	var capabilities []support.Capability
	if len(row.AnnouncedCapabilities) > 0 {
		capabilities, err = support.NormalizeCapabilities(row.AnnouncedCapabilities)
		if err != nil {
			return pairing.Announcement{}, werr.Wrapf(
				errors.Join(errorz.StorageFailure, err), "stored announced capabilities are invalid")
		}
	}

	return pairing.Announcement{Release: release, Capabilities: capabilities}, nil
}

func supportAnswer(row sqlc.HubSupport) (pairing.SupportAnswer, error) {
	answer := pairing.SupportAnswer{
		Admission:  nil,
		Refusal:    nil,
		ObservedAt: time.UnixMilli(row.ObservedAtUnixMs).UTC(),
	}

	if row.State == encode.SupportStateUpdateRequired {
		minimum, err := storedNullableRelease("minimum_release", row.MinimumRelease)
		if err != nil {
			return answer, err
		}

		answer.Refusal = &pairing.SupportRefusal{
			MinimumRelease: minimum,
			Reason:         support.Reason(row.Reason),
			Detail:         row.Detail,
		}

		return answer, nil
	}

	state, err := storedState(row.State)
	if err != nil {
		return answer, err
	}

	hubRelease, err := storedNullableRelease("hub_release", row.HubRelease)
	if err != nil {
		return answer, err
	}

	latest, err := storedNullableRelease("latest_release", row.LatestRelease)
	if err != nil {
		return answer, err
	}

	if !row.SupportedUntilUnixMs.Valid || !row.UpdateRequired.Valid {
		return answer, werr.Wrapf(errorz.StorageFailure, "stored Hub admission has no deadline or update flag")
	}

	answer.Admission = &pairing.SupportAdmission{
		HubRelease: hubRelease,
		Status: support.Status{
			State:                state,
			LatestRelease:        latest,
			SupportedUntilUnixMs: row.SupportedUntilUnixMs.Int64,
			UpdateRequired:       row.UpdateRequired.Bool,
			Reason:               support.Reason(row.Reason),
			Detail:               row.Detail,
		},
	}

	return answer, nil
}

// supportPolicy is nil while no policy is stored; the shape CHECK keeps the
// three columns all set or all NULL.
func supportPolicy(row sqlc.HubSupport) *pairing.SupportPolicy {
	if !row.PolicyIssuedAtUnixMs.Valid {
		return nil
	}

	return &pairing.SupportPolicy{
		Signed: pairing.SignedArtifact{
			Canonical:         row.PolicyBytes,
			IdentitySignature: row.PolicySignature,
		},
		IssuedAtUnixMs: row.PolicyIssuedAtUnixMs.Int64,
	}
}

// storedState reads an admission's stored state. Unknown reads as the zero
// state: the number the Hub sent is not stored, and zero names no state this
// build knows, which is what unknown says.
func storedState(value string) (support.State, error) {
	switch value {
	case encode.SupportStateSupported:
		return support.StateSupported, nil
	case encode.SupportStateUpdateAvailable:
		return support.StateUpdateAvailable, nil
	case encode.SupportStateUnknown:
		return 0, nil
	default:
		return 0, werr.Wrapf(errorz.StorageFailure, "stored Hub support state %q is not a known value", value)
	}
}

func storedNullableRelease(column string, value pgtype.Text) (support.Release, error) {
	if !value.Valid {
		return support.Release{}, werr.Wrapf(errorz.StorageFailure, "stored Hub support has no %s", column)
	}

	return storedRelease(column, value.String)
}

func storedRelease(column, value string) (support.Release, error) {
	release, err := support.ParseRelease(value)
	if err != nil {
		return support.Release{}, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err), "stored %s is not a release", column)
	}

	return release, nil
}
