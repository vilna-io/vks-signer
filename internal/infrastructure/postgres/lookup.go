package postgres

import (
	"errors"

	"github.com/jackc/pgx/v5"
)

// lookup turns the result of a single-row read into the (T, bool, error) shape:
// a missing row, pgx.ErrNoRows, is (zero, false, nil) and never an error, a row
// is (row, true, nil), and any other failure comes back as it is. The caller
// frames that failure, because the frame has to name the repository method and
// not this helper.
//
//	row, found, err := lookup(r.sql.AccountFindByAccountID(ctx, client, id))
//	if err != nil {
//		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account")
//	}
//
// A read where pgx.ErrNoRows is not absence keeps its hand-written shape.
func lookup[T any](row T, err error) (T, bool, error) {
	if err == nil {
		return row, true, nil
	}

	var zero T

	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}

	return zero, false, err
}
