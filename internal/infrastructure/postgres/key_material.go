package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// KeyShareRepo persists every key share the node holds of an account, one
// per key epoch: pending, accepted, active or quarantined. It never sees a
// decrypted share: only the sealed bytes and the public values they answer
// to cross this adapter. A share is erased by deleting its row.
type KeyShareRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewKeyShareRepo(handle Handle) *KeyShareRepo {
	return &KeyShareRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert stores a share's sealed bytes and reports whether it inserted a row.
// False means the epoch already holds a share, which is never replaced.
func (r *KeyShareRepo) Insert(ctx context.Context, value *account.Material) (bool, error) {
	_, err := r.sql.KeyMaterialInsert(ctx, r.Client(ctx), r.encoder.MaterialInsert(value))

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting key material")
	}

	return created, nil
}

// Get reads the share of the account at the key epoch; false when the node
// holds none there.
func (r *KeyShareRepo) Get(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, bool, error) {
	row, found, err := lookup(r.sql.KeyMaterialFindByAccountIDAndKeyEpoch(
		ctx, r.Client(ctx), sqlc.KeyMaterialFindByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting key material")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.Material(row), true, nil
}

// GetLock reads and locks the share of the account at the key epoch for the
// rest of the caller's unit; false when the node holds none there, in which
// case nothing is locked.
func (r *KeyShareRepo) GetLock(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.KeyMaterialGetLockByAccountIDAndKeyEpoch(
		ctx, client, sqlc.KeyMaterialGetLockByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking key material")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.Material(row), true, nil
}

// ListLock reads and locks every share of the account for the rest of the
// caller's unit, in key epoch order; none when the node holds none.
func (r *KeyShareRepo) ListLock(ctx context.Context, accountID ids.AccountID) ([]*account.Material, error) {
	rows, err := r.sql.KeyMaterialListLockByAccountID(ctx, r.TxClient(ctx), accountID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking the key shares of an account")
	}

	shares := make([]*account.Material, 0, len(rows))
	for _, row := range rows {
		shares = append(shares, r.decoder.Material(row))
	}

	return shares, nil
}

// SetState moves the share of the account at the key epoch to the state and
// reports how many rows it moved: zero when the node holds no share there.
// The move is the caller's to judge; the table checks only the state's name.
func (r *KeyShareRepo) SetState(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
	state account.MaterialState,
	at time.Time,
) (int64, error) {
	affected, err := r.sql.KeyMaterialUpdateState(ctx, r.TxClient(ctx), sqlc.KeyMaterialUpdateStateParams{
		State: string(state), UpdatedAt: pgconv.Timestamptz(at), AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating key material state")
	}

	return affected, nil
}

// DeletePending erases the pending share of the account, if any, and
// reports how many rows it deleted. Accepted, active and quarantined shares
// stay.
func (r *KeyShareRepo) DeletePending(ctx context.Context, accountID ids.AccountID) (int64, error) {
	affected, err := r.sql.KeyMaterialDeletePending(ctx, r.TxClient(ctx), accountID.UUID())
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "erasing the pending key share")
	}

	return affected, nil
}

// DeleteBelow erases every share of the account below the key epoch, in
// whatever state, and reports how many rows it deleted.
func (r *KeyShareRepo) DeleteBelow(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (int64, error) {
	affected, err := r.sql.KeyMaterialDeleteBelow(ctx, r.TxClient(ctx), sqlc.KeyMaterialDeleteBelowParams{
		AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "erasing the key shares below a key epoch")
	}

	return affected, nil
}
