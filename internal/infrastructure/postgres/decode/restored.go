package decode

import (
	"bytes"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// RestoredShare decodes one restored share. A negative key epoch, sealed
// bytes that are not the hash stored beside them and sealed bytes that do
// not decode are storage failures.
func (*Decoder) RestoredShare(row sqlc.RestoredShare) (*transfer.RestoredShare, error) {
	if row.KeyEpoch < 0 {
		return nil, werr.Wrapf(
			errorz.StorageFailure,
			"stored restored share key epoch %d is out of range",
			row.KeyEpoch,
		)
	}

	if artifact.Hash(row.SealedBytes) != row.SealedHash {
		return nil, werr.Wrapf(errorz.StorageFailure, "a stored restored share is not the bytes its hash names")
	}

	sealed, err := secret.DecodeSealed(row.SealedBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a stored restored share")
	}

	return &transfer.RestoredShare{
		AccountID: ids.AccountID(
			row.AccountID,
		),
		KeyEpoch:       uint64(row.KeyEpoch),
		AttemptID:      ids.AttemptID(row.AttemptID),
		Seat:           row.Seat,
		Suite:          row.Suite,
		BackendVersion: row.BackendVersion,
		Sealed:         sealed,
		OwnPublicShare: bytes.Clone(row.OwnPublicShare),
		StoredAt:       pgconv.UTC(row.StoredAt),
	}, nil
}
