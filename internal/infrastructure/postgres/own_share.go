package postgres

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// OwnShareRepo caches the node's own public share of an account at a key
// epoch, one per account and epoch of the key material the node holds. The
// first value stored stays: a row is never rewritten or deleted. Only the
// signer process holds grants on the table.
type OwnShareRepo struct {
	Handle

	sql *sqlc.Queries
}

func NewOwnShareRepo(handle Handle) *OwnShareRepo {
	return &OwnShareRepo{Handle: handle, sql: sqlc.New()}
}

// Put caches the own public share of the account at the key epoch; nothing
// when one is cached already, which stays as it is.
func (r *OwnShareRepo) Put(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, share []byte, at time.Time,
) error {
	_, err := r.sql.OwnPublicShareInsert(ctx, r.Client(ctx), sqlc.OwnPublicShareInsertParams{
		AccountID: accountID.UUID(), KeyEpoch: keyEpoch, OwnPublicShare: share, ReadAt: pgconv.Timestamptz(at),
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "caching an own public share")
	}

	return nil
}

// Get reads the cached own public share of the account at the key epoch;
// false when none is cached.
func (r *OwnShareRepo) Get(ctx context.Context, accountID ids.AccountID, keyEpoch int64) ([]byte, bool, error) {
	row, found, err := lookup(r.sql.OwnPublicShareFind(ctx, r.Client(ctx), sqlc.OwnPublicShareFindParams{
		AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
	}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading an own public share")
	}

	if !found {
		return nil, false, nil
	}

	return bytes.Clone(row.OwnPublicShare), true, nil
}
