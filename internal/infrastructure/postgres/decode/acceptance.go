package decode

import (
	"bytes"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AccountAcceptance decodes one acceptance row. A negative key epoch is a
// storage failure: the table's check refuses one.
func (*Decoder) AccountAcceptance(row sqlc.AccountAcceptance) (*account.Acceptance, error) {
	if row.KeyEpoch < 0 {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored acceptance key epoch %d is out of range", row.KeyEpoch)
	}

	return &account.Acceptance{
		AccountID: ids.AccountID(row.AccountID), VaultID: ids.VaultID(row.VaultID), KeyEpoch: uint64(row.KeyEpoch),
		CertificateHash: row.CertificateHash, Bytes: bytes.Clone(row.AcceptanceBytes), Hash: row.AcceptanceHash,
		AcceptedAt: pgconv.UTC(row.AcceptedAt),
	}, nil
}
