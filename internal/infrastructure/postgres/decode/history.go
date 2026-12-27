package decode

import (
	"bytes"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AccountHistory decodes one history row. A negative key epoch is a storage
// failure: the table's check refuses one.
func (*Decoder) AccountHistory(row sqlc.AccountHistory) (*transfer.History, error) {
	if row.KeyEpoch < 0 {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored history key epoch %d is out of range", row.KeyEpoch)
	}

	return &transfer.History{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: uint64(row.KeyEpoch), VaultID: ids.VaultID(row.VaultID),
		VaultHash: row.VaultHash, CertificateHash: row.CertificateHash, File: bytes.Clone(row.CertificateFile),
		StoredAt: pgconv.UTC(row.StoredAt),
	}, nil
}

// HistoryStates decodes the states of an account's history rows. A negative
// key epoch is a storage failure: the table's check refuses one.
func (*Decoder) HistoryStates(rows []sqlc.AccountHistorySelectStatesRow) ([]transfer.HistoryState, error) {
	states := make([]transfer.HistoryState, 0, len(rows))

	for _, row := range rows {
		if row.KeyEpoch < 0 {
			return nil, werr.Wrapf(errorz.StorageFailure, "stored history key epoch %d is out of range", row.KeyEpoch)
		}

		states = append(states, transfer.HistoryState{
			KeyEpoch: uint64(row.KeyEpoch), VaultID: ids.VaultID(row.VaultID),
			VaultHash: row.VaultHash, CertificateHash: row.CertificateHash,
		})
	}

	return states, nil
}
