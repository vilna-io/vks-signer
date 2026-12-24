package encode

import (
	"math"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AccountHistoryInsert carries one history row. A key epoch past the range
// of a bigint is a storage failure: no certificate the node verifies has one.
func (*Encoder) AccountHistoryInsert(h transfer.History) (sqlc.AccountHistoryInsertParams, error) {
	if h.KeyEpoch > math.MaxInt64 {
		return sqlc.AccountHistoryInsertParams{}, werr.Wrapf(errorz.StorageFailure,
			"history key epoch %d does not fit a bigint", h.KeyEpoch)
	}

	return sqlc.AccountHistoryInsertParams{
		AccountID: h.AccountID.UUID(), KeyEpoch: int64(h.KeyEpoch), VaultID: h.VaultID.UUID(),
		VaultHash: h.VaultHash, CertificateHash: h.CertificateHash, CertificateFile: h.File,
		StoredAt: pgconv.Timestamptz(h.StoredAt),
	}, nil
}
