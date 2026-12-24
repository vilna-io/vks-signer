package backup

import (
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Copy is one verified, signed copy of a seat's share the node stores for a
// round: who published it, the hash of the stored artifact, the seat's own
// public share it carries, and the artifact itself.
type Copy struct {
	AccountID      ids.AccountID
	RoundID        ids.RoundID
	Seat           string
	SignerID       ids.SignerID
	BackupHash     string
	OwnPublicShare []byte
	Artifact       Signed
	StoredAt       time.Time
}

// Pin is the own public share the node first verified a copy of a seat of an
// account under. A later copy of the seat carrying another one is not
// attested; MismatchRecordedAt is when the node recorded the first such copy.
type Pin struct {
	AccountID          ids.AccountID
	Seat               string
	OwnPublicShare     []byte
	PinnedAt           time.Time
	MismatchRecordedAt null.Null[time.Time]
}

// PublishingSeat returns the seat signerID publishes a copy of its share for
// in a round under roundVersion, when the account's share was made under
// accountVersion: the seat it holds in roundVersion, provided accountVersion
// has the same signer on that seat under the same identity and encryption key
// fingerprints. Otherwise the share it holds is not the one the seat's copy
// must carry, and it reports false.
//
// Both versions are the node's own stored ones; a layout-1 seat kept by name
// in a layout-2 version is the same seat.
func PublishingSeat(
	accountVersion, roundVersion artifacts.VaultManifest, signerID ids.SignerID,
) (string, bool) {
	if signerID.IsZero() {
		return "", false
	}

	seat, ok := roundVersion.SeatOf(signerID.UUID())
	if !ok {
		return "", false
	}

	current, ok := roundVersion.HolderOf(seat)
	if !ok || current.SignerID != signerID.UUID() {
		return "", false
	}

	original, ok := accountVersion.HolderOf(seat)
	if !ok || original.SignerID != signerID.UUID() {
		return "", false
	}

	if original.IdentityKeyFingerprint != current.IdentityKeyFingerprint ||
		original.EncryptionKeyFingerprint != current.EncryptionKeyFingerprint {
		return "", false
	}

	return seat, true
}
