package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ErrNotOutermost is returned, wrapped, by DoConsistentRead and DoOutermost
// when a unit of work is already open in the context. DoConsistentRead's
// caller asked for a read-only repeatable read snapshot, which joining the open
// unit would silently replace with the ordinary two snapshots of a read
// committed unit; DoOutermost's caller acts on its own commit, which joining
// would hand to the open unit. Either call is refused before the callback runs.
var ErrNotOutermost = errors.New("a unit of work is already open")

// Manager owns write and repeatable-read transaction boundaries for application services.
type Manager struct {
	handle Handle
}

func NewManager(handle Handle) *Manager {
	return &Manager{handle: handle}
}

// readWrite begins every read-write unit at READ COMMITTED, named rather than
// taken from the server's default: units lock a row, wait for another unit
// that holds it, and then rely on each later statement seeing what that unit
// committed. Under REPEATABLE READ, which an operator could set as the LOGIN's
// default, a later statement would read the snapshot taken before the wait.
func readWrite() pgx.TxOptions {
	return pgx.TxOptions{IsoLevel: pgx.ReadCommitted}
}

// Do runs a read-write unit of work and joins the one already open in ctx: a
// repository's own Do inside any unit shares that unit's commit.
func (m *Manager) Do(ctx context.Context, fn func(context.Context) error) error {
	return m.execute(ctx, readWrite(), fn)
}

// DoOutermost runs a read-write unit of work that must be its own: it refuses
// any open unit before fn runs, errors.Is(err, ErrNotOutermost), instead of
// joining it. A caller that acts once the unit committed -- tells another
// party what it wrote -- needs the commit to be the one it waits for.
func (m *Manager) DoOutermost(ctx context.Context, fn func(context.Context) error) error {
	if InTransaction(ctx) {
		return werr.Wrapf(ErrNotOutermost, "postgres: DoOutermost")
	}

	return m.execute(ctx, readWrite(), fn)
}

// DoConsistentRead runs fn inside a read-only REPEATABLE READ unit: every
// statement in fn sees the single snapshot taken at the first one, so a page
// and its total are one view of the data.
//
// It is the outermost boundary by contract and refuses any open unit before fn
// runs, a read-only one included: errors.Is(err, ErrNotOutermost) holds. A
// repository that has to share the caller's snapshot calls Do, which joins.
func (m *Manager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	if InTransaction(ctx) {
		return werr.Wrapf(ErrNotOutermost, "postgres: DoConsistentRead")
	}

	return m.execute(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	}, fn)
}

// rollbackTimeout bounds the rollback that releases a unit after its request
// context is gone.
const rollbackTimeout = 5 * time.Second

func (m *Manager) execute(ctx context.Context, options pgx.TxOptions, fn func(context.Context) error) error {
	if InTransaction(ctx) {
		return fn(ctx)
	}

	tx, err := m.handle.root.BeginTx(ctx, options)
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
