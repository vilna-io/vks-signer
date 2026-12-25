package encode

import (
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// RestoredShareInsert carries one restored share: its sealed form, the only
// form a restored share is stored in, and the hash of those bytes. A key
// epoch past the range of a bigint is a storage failure: the node admits no
// try at such an epoch.
func (e *Encoder) RestoredShareInsert(share transfer.RestoredShare) (sqlc.RestoredShareInsertParams, error) {
	keyEpoch, err := e.TransferKeyEpoch(share.KeyEpoch)
	if err != nil {
		return sqlc.RestoredShareInsertParams{}, err
	}

	sealed := share.Sealed.Encode()

	return sqlc.RestoredShareInsertParams{
		AccountID: share.AccountID.UUID(), KeyEpoch: keyEpoch, AttemptID: share.AttemptID.UUID(), Seat: share.Seat,
		Suite: share.Suite, BackendVersion: share.BackendVersion, SealedBytes: sealed,
		SealedHash: artifact.Hash(sealed), OwnPublicShare: share.OwnPublicShare,
		StoredAt: pgconv.Timestamptz(share.StoredAt),
	}, nil
}
