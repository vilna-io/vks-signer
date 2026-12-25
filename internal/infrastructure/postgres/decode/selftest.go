package decode

import (
	"bytes"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// TransferSelfTest decodes the self-test of a try as it was adopted. A key
// epoch below one is a storage failure: the table's check refuses one.
func (*Decoder) TransferSelfTest(row sqlc.TransferSelfTest) (*transfer.SelfTest, error) {
	if row.KeyEpoch < 1 {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored self-test key epoch %d is out of range", row.KeyEpoch)
	}

	quorum := make([]ids.SignerID, 0, len(row.QuorumSignerIds))
	for _, signerID := range row.QuorumSignerIds {
		quorum = append(quorum, ids.SignerID(signerID))
	}

	return &transfer.SelfTest{
		AttemptID: ids.AttemptID(row.AttemptID), AccountID: ids.AccountID(row.AccountID),
		KeyEpoch: uint64(row.KeyEpoch), TryAttemptID: ids.AttemptID(row.TryAttemptID), Quorum: quorum,
		RequestBytes: bytes.Clone(row.RequestBytes), RequestHash: row.RequestHash,
		ExpiresAt: pgconv.UTC(row.ExpiresAt), ParentExpiresAt: pgconv.UTC(row.ParentExpiresAt),
		CreatedAt: pgconv.UTC(row.CreatedAt),
	}, nil
}

// TransferSelfTestAttempt decodes the lifecycle of the self-test of a try
// as a ceremony attempt of kind activation, the shape the worker's lifecycle
// code serves.
func (*Decoder) TransferSelfTestAttempt(row sqlc.TransferSelfTest) *account.Attempt {
	return &account.Attempt{
		AttemptID:     ids.AttemptID(row.AttemptID),
		AccountID:     ids.AccountID(row.AccountID),
		KeyEpoch:      row.KeyEpoch,
		Kind:          account.AttemptKindActivation,
		State:         account.AttemptState(row.State),
		RequestBytes:  bytes.Clone(row.RequestBytes),
		RequestHash:   row.RequestHash,
		ResponseBytes: bytes.Clone(row.ResponseBytes),
		ResponseHash:  textNull(row.ResponseHash),
		ErrorCode:     textNull(row.ErrorCode),
		ErrorDetail:   textNull(row.ErrorDetail),
		ExpiresAt:     pgconv.UTC(row.ExpiresAt),
		StartedAt:     pgconv.UTCNullable(row.StartedAt),
		EndedAt:       pgconv.UTCNullable(row.EndedAt),
		CreatedAt:     pgconv.UTC(row.CreatedAt),
		UpdatedAt:     pgconv.UTC(row.UpdatedAt),
	}
}
