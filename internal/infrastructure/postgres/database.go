package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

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

	return nil, fmt.Errorf("repository operation requires an application transaction: %w", errorz.StorageFailure)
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

func (m *Manager) execute(ctx context.Context, options pgx.TxOptions, fn func(context.Context) error) error {
	if _, ok := ctx.Value(transactionContextKey{}).(pgx.Tx); ok {
		return fn(ctx)
	}

	tx, err := m.database.root.BeginTx(ctx, options)
	if err != nil {
		return storageError(err, "beginning postgres transaction")
	}

	txContext := context.WithValue(ctx, transactionContextKey{}, tx)
	err = fn(txContext)
	if err != nil {
		rollbackErr := tx.Rollback(ctx)
		if rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			return storageError(errors.Join(err, rollbackErr), "rolling back postgres transaction")
		}

		return err
	}

	err = tx.Commit(ctx)
	if err != nil {
		return storageError(err, "committing postgres transaction")
	}

	return nil
}

// storageError attaches the StorageFailure classification to every
// repository error. The execution seam (mpcattempt.Bindings reads through
// these repositories) reads it back via errors.Is to decide leave-attempt-live
// in workers/announcement_responder's classifyExecution.
func storageError(err error, operation string) error {
	return fmt.Errorf("%s: %w: %w", operation, errorz.StorageFailure, err)
}

func encodeTimestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, Valid: true}
}
