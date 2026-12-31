package encode

import (
	"math"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// TransferKeyEpoch carries a try's key epoch. One past the range of a bigint
// is a storage failure: the node admits no try at such an epoch.
func (*Encoder) TransferKeyEpoch(keyEpoch uint64) (int64, error) {
	if keyEpoch > math.MaxInt64 {
		return 0, werr.Wrapf(errorz.StorageFailure, "transfer key epoch %d does not fit a bigint", keyEpoch)
	}

	return int64(keyEpoch), nil
}

// TransferTryInsert carries one try. A key epoch past the range of a bigint
// is a storage failure: the node admits no try at such an epoch.
func (e *Encoder) TransferTryInsert(t transfer.Try) (sqlc.TransferTryInsertParams, error) {
	keyEpoch, err := e.TransferKeyEpoch(t.KeyEpoch)
	if err != nil {
		return sqlc.TransferTryInsertParams{}, err
	}

	baseKeyEpoch, err := e.TransferKeyEpoch(t.BaseKeyEpoch)
	if err != nil {
		return sqlc.TransferTryInsertParams{}, err
	}

	return sqlc.TransferTryInsertParams{
		AccountID: t.AccountID.UUID(), KeyEpoch: keyEpoch, VaultID: t.VaultID.UUID(), AttemptID: t.AttemptID.UUID(),
		ManifestCanonical: t.Manifest, ManifestHash: t.ManifestHash, TargetVaultHash: t.TargetHash,
		BaseCertificateHash: t.BaseCertificateHash, BaseKeyEpoch: baseKeyEpoch, Role: string(t.Role),
		OwnSeat: t.OwnSeat, ExpiresAt: pgconv.Timestamptz(t.ExpiresAt), AdmittedAt: pgconv.Timestamptz(t.AdmittedAt),
	}, nil
}

// TransferTryAttestKey carries a try's key attestation.
func (e *Encoder) TransferTryAttestKey(
	accountID ids.AccountID,
	keyEpoch uint64,
	attemptID ids.AttemptID,
	attestation transfer.Signed,
	attestedAt time.Time,
) (sqlc.TransferTryAttestKeyParams, error) {
	epoch, err := e.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return sqlc.TransferTryAttestKeyParams{}, err
	}

	return sqlc.TransferTryAttestKeyParams{
		KeyAttestationCanonical: attestation.Canonical, KeyAttestationSignature: attestation.IdentitySignature,
		KeyAttestedAt: pgconv.Timestamptz(attestedAt), AccountID: accountID.UUID(), KeyEpoch: epoch,
		AttemptID: attemptID.UUID(),
	}, nil
}
