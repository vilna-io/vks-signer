package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type beginner interface {
	sqlc.DBTX
	BeginTx(ctx context.Context, options pgx.TxOptions) (pgx.Tx, error)
}

type transactionContextKey struct{}

// InTransaction reports whether a unit of work opened by a Manager is open in
// ctx. It is the one spelling of "is a unit open" for a caller that has to
// refuse or branch on it.
func InTransaction(ctx context.Context) bool {
	_, ok := ctx.Value(transactionContextKey{}).(pgx.Tx)

	return ok
}

// Handle is how a repository reaches the database: the open unit's client when
// a unit is open, the pool otherwise. It holds the only reference to the pool a
// repository has, so a repository never falls back to it by accident.
//
// Every repository error is classified as errorz.StorageFailure where it is
// raised, as werr.Wrapf(errors.Join(errorz.StorageFailure, err), "<operation>"),
// so the frame names the repository method and not a shared helper. The
// execution seam (mpcattempt.Bindings reads through these repositories) reads
// the classification back via errors.Is to decide leave-attempt-live in
// workers/announcementresponder's classifyExecution.
type Handle struct {
	root beginner
}

// NewHandle returns the Handle over root, the pool or connection the Manager
// opens its units on.
func NewHandle(root beginner) Handle {
	return Handle{root: root}
}

// Client returns the open unit's client, or the pool when none is open. It is
// for a single-statement read that needs no unit; a method that locks, or whose
// statements must commit or roll back together, uses TxClient.
func (h Handle) Client(ctx context.Context) sqlc.DBTX {
	if tx, ok := ctx.Value(transactionContextKey{}).(pgx.Tx); ok {
		return tx
	}

	return h.root
}

// TxClient returns the open unit's client and panics when none is open. A
// missing unit where one is required is a caller defect, never a runtime
// condition: the method was called outside Manager.Do, and falling back to the
// pool would run a lock or a multi-statement write without one.
func (Handle) TxClient(ctx context.Context) sqlc.DBTX {
	tx, ok := ctx.Value(transactionContextKey{}).(pgx.Tx)
	if !ok {
		panic(missingUnitMessage)
	}

	return tx
}

const missingUnitMessage = "postgres: TxClient requires an open unit, call it inside Manager.Do"
