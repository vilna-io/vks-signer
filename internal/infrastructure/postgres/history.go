package postgres

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// HistoryRepo keeps the final certificates of accounts the node holds no
// state of, one per account and key epoch.
//
// Put runs inside the caller's unit, after the caller locked the certificate's
// vault row (VaultRepo.GetLockByVaultID). A row is never rewritten or
// deleted: the first certificate stored for an account and epoch stays. Only
// the signer process holds grants on the table.
type HistoryRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewHistoryRepo(handle Handle) *HistoryRepo {
	return &HistoryRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Put stores a history row and reports whether it did: false when the
// account already has a row for the key epoch, which is left as it is.
func (r *HistoryRepo) Put(ctx context.Context, h transfer.History) (bool, error) {
	params, err := r.encoder.AccountHistoryInsert(h)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding account history")
	}

	affected, err := r.sql.AccountHistoryInsert(ctx, r.TxClient(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing account history")
	}

	return affected == 1, nil
}

// Greatest reads the history row of the account with the greatest key
// epoch; false when the account has none.
func (r *HistoryRepo) Greatest(ctx context.Context, accountID ids.AccountID) (*transfer.History, bool, error) {
	row, found, err := lookup(r.sql.AccountHistoryFindGreatest(ctx, r.Client(ctx), r.encoder.AccountID(accountID)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading account history")
	}

	if !found {
		return nil, false, nil
	}

	history, err := r.decoder.AccountHistory(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account history")
	}

	return history, true, nil
}

// States reads where each history row of the account stands, by key epoch
// ascending; none when the account has no row.
func (r *HistoryRepo) States(ctx context.Context, accountID ids.AccountID) ([]transfer.HistoryState, error) {
	rows, err := r.sql.AccountHistorySelectStates(ctx, r.Client(ctx), r.encoder.AccountID(accountID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the account history states")
	}

	states, err := r.decoder.HistoryStates(rows)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding the account history states")
	}

	return states, nil
}

// ByHash reads the history row of the account with the certificate hash;
// false when the account has none.
func (r *HistoryRepo) ByHash(
	ctx context.Context, accountID ids.AccountID, certificateHash string,
) (*transfer.History, bool, error) {
	row, found, err := lookup(r.sql.AccountHistoryFindByCertificateHash(ctx, r.Client(ctx),
		sqlc.AccountHistoryFindByCertificateHashParams{
			CertificateHash: certificateHash, AccountID: r.encoder.AccountID(accountID),
		}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading account history by hash")
	}

	if !found {
		return nil, false, nil
	}

	history, err := r.decoder.AccountHistory(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account history")
	}

	return history, true, nil
}
