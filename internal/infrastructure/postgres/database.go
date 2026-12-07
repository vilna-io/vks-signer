package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type beginner interface {
	sqlc.DBTX
	BeginTx(ctx context.Context, options pgx.TxOptions) (pgx.Tx, error)
}

// Database routes repository calls to an ambient application transaction when present.
//
// Every repository error is classified as errorz.StorageFailure where it is
// raised, as werr.Wrapf(errors.Join(errorz.StorageFailure, err), "<operation>"),
// so the frame names the repository method and not a shared helper. The
// execution seam (mpcattempt.Bindings reads through these repositories) reads
// the classification back via errors.Is to decide leave-attempt-live in
// workers/announcementresponder's classifyExecution.
type Database struct {
	root beginner
}

func NewDatabase(root beginner) *Database {
	return &Database{root: root}
}

type transactionContextKey struct{}

func (d *Database) client(ctx context.Context) sqlc.DBTX {
	if tx, ok := ctx.Value(transactionContextKey{}).(pgx.Tx); ok {
		return tx
	}

	return d.root
}

func (*Database) transactionClient(ctx context.Context) (sqlc.DBTX, error) {
	if tx, ok := ctx.Value(transactionContextKey{}).(pgx.Tx); ok {
		return tx, nil
	}

	return nil, werr.Wrapf(errorz.StorageFailure, "repository operation requires an application transaction")
}

// Manager owns write and repeatable-read transaction boundaries for application services.
type Manager struct {
	database *Database
}

func NewManager(database *Database) *Manager {
	return &Manager{database: database}
}

func (m *Manager) Do(ctx context.Context, fn func(context.Context) error) error {
	return m.execute(ctx, pgx.TxOptions{}, fn)
}

func (m *Manager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	return m.execute(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	}, fn)
}

// rollbackTimeout bounds the rollback that releases a unit after its request
// context is gone.
const rollbackTimeout = 5 * time.Second

func (m *Manager) execute(ctx context.Context, options pgx.TxOptions, fn func(context.Context) error) error {
	if _, ok := ctx.Value(transactionContextKey{}).(pgx.Tx); ok {
		return fn(ctx)
	}

	tx, err := m.database.root.BeginTx(ctx, options)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "beginning postgres transaction")
	}

	// A callback that panics never reaches the return below; the deferred
	// rollback releases the transaction and the panic continues to the caller.
	settled := false

	defer func() {
		if !settled {
			_ = rollback(ctx, tx)
		}
	}()

	txContext := context.WithValue(ctx, transactionContextKey{}, tx)
	err = fn(txContext)

	settled = true

	if err != nil {
		return abandon(ctx, tx, err)
	}

	err = tx.Commit(ctx)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "committing postgres transaction")
	}

	return nil
}

// abandon rolls a failed unit back and returns the callback's error. A unit
// whose request ended while it ran stays a storage failure that carries the
// context's own error, as it was when the rollback itself failed under the dead
// context: callers classify it as transient, never as the callback's permanent
// verdict.
func abandon(ctx context.Context, tx pgx.Tx, cause error) error {
	rollbackErr := rollback(ctx, tx)
	if rollbackErr == nil {
		rollbackErr = ctx.Err()
	}

	if rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
		return werr.Wrapf(
			errors.Join(errorz.StorageFailure, errors.Join(cause, rollbackErr)),
			"rolling back postgres transaction",
		)
	}

	return cause
}

// rollback runs under a context detached from the request's cancellation and
// bounded by rollbackTimeout: a cancelled request must still release its
// transaction, and a rollback that could wait forever would hold the caller.
func rollback(ctx context.Context, tx pgx.Tx) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()

	err := tx.Rollback(cleanup)
	if err != nil {
		return werr.Wrapf(err, "rolling back postgres transaction")
	}

	return nil
}

func encodeTimestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, Valid: true}
}
