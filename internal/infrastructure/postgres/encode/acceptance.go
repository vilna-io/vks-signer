package encode

import (
	"math"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AccountAcceptanceRaise carries one acceptance row. A key epoch past the
// range of a bigint is a storage failure: no certificate the node accepts
// has one.
func (*Encoder) AccountAcceptanceRaise(a account.Acceptance) (sqlc.AccountAcceptanceRaiseParams, error) {
	if a.KeyEpoch > math.MaxInt64 {
		return sqlc.AccountAcceptanceRaiseParams{}, werr.Wrapf(errorz.StorageFailure,
			"acceptance key epoch %d does not fit a bigint", a.KeyEpoch)
	}

	return sqlc.AccountAcceptanceRaiseParams{
		AccountID: a.AccountID.UUID(), VaultID: a.VaultID.UUID(), KeyEpoch: int64(a.KeyEpoch),
		CertificateHash: a.CertificateHash, AcceptanceBytes: a.Bytes, AcceptanceHash: a.Hash,
		AcceptedAt: pgconv.Timestamptz(a.AcceptedAt),
	}, nil
}
