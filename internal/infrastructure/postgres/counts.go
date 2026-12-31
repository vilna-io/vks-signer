package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// CountRepo keeps the node's three window counts of each account in one
// row: the change runs it admitted, the self-tests it adopted and the
// acceptances it signed. A take counts one more under the row's own lock and
// reports whether it did: false when the count is at the limit within its
// window. A count whose window ended counts as none, and the take starts it
// again at one with expiresAt as its end; a count that goes on keeps its end.
// A row is never deleted.
type CountRepo struct {
	Handle

	sql *sqlc.Queries
}

func NewCountRepo(handle Handle) *CountRepo {
	return &CountRepo{Handle: handle, sql: sqlc.New()}
}

// TakeRun counts one more change run of the account.
func (r *CountRepo) TakeRun(
	ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time,
) (bool, error) {
	_, taken, err := lookup(r.sql.AccountCountsTakeRun(ctx, r.TxClient(ctx), sqlc.AccountCountsTakeRunParams{
		AccountID: accountID.UUID(), ExpiresAt: pgconv.Timestamptz(expiresAt), Now: pgconv.Timestamptz(now),
		Limit: limit,
	}))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "taking a change run of the account")
	}

	return taken, nil
}

// TakeSelfTest counts one more self-test of the account.
func (r *CountRepo) TakeSelfTest(
	ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time,
) (bool, error) {
	_, taken, err := lookup(r.sql.AccountCountsTakeSelfTest(ctx, r.TxClient(ctx),
		sqlc.AccountCountsTakeSelfTestParams{
			AccountID: accountID.UUID(), ExpiresAt: pgconv.Timestamptz(expiresAt), Now: pgconv.Timestamptz(now),
			Limit: limit,
		}))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "taking a self-test of the account")
	}

	return taken, nil
}

// TakeAcceptance counts one more acceptance of the account.
func (r *CountRepo) TakeAcceptance(
	ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time,
) (bool, error) {
	_, taken, err := lookup(r.sql.AccountCountsTakeAcceptance(ctx, r.TxClient(ctx),
		sqlc.AccountCountsTakeAcceptanceParams{
			AccountID: accountID.UUID(), ExpiresAt: pgconv.Timestamptz(expiresAt), Now: pgconv.Timestamptz(now),
			Limit: limit,
		}))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "taking an acceptance of the account")
	}

	return taken, nil
}

// Get reads the counts of the account at now: zero for a count whose window
// ended and for an account with no row.
func (r *CountRepo) Get(ctx context.Context, accountID ids.AccountID, now time.Time) (account.Counts, error) {
	row, err := r.sql.AccountCountsGet(ctx, r.Client(ctx), sqlc.AccountCountsGetParams{
		Now: pgconv.Timestamptz(now), AccountID: accountID.UUID(),
	})
	if err != nil {
		return account.Counts{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the account's counts")
	}

	return account.Counts{Runs: row.Runs, SelfTests: row.SelfTests, Acceptances: row.Acceptances}, nil
}
