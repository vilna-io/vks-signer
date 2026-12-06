package postgres

import (
	"context"
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type AccountRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewAccountRepo(database *Database) *AccountRepo {
	return &AccountRepo{
		database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(),
	}
}

// Create writes an account and its first epoch row inside ONE transaction.
// The pair is a creation-order circle under accounts_active_epoch_fkey --
// DEFERRABLE INITIALLY DEFERRED exactly for this write -- and a caller that
// inserted the two rows on separate connections would hold an account whose
// epoch check fires only at its own COMMIT, far from the code that could
// still write the epoch. Splitting the write is therefore not offered: the
// circle exists only at birth, and Create is the only door through it.
func (r *AccountRepo) Create(ctx context.Context, value *account.Account, epoch *account.Epoch) (bool, error) {
	if epoch == nil || epoch.AccountID != value.AccountID || epoch.KeyEpoch != value.KeyEpoch {
		// backend.failure, not a request code: the epoch is minted in this
		// process beside the account it belongs to, never read off the wire,
		// so a mismatched pair is a programming error.
		return false, werr.Wrapf(errorz.BackendFailure, "first epoch does not match the account it is born with")
	}

	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return false, err
	}

	_, err = r.sql.AccountInsert(ctx, client, r.encoder.AccountInsert(value))

	matched, insertErr := r.classifyInsert(ctx, value, err)
	if insertErr != nil || !matched {
		return false, insertErr
	}

	_, err = r.sql.AccountEpochInsert(ctx, client, r.encoder.EpochInsert(epoch))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting the account's first epoch")
	}

	return true, nil
}

func (r *AccountRepo) GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, error) {
	row, err := r.sql.AccountFindByAccountID(ctx, r.database.client(ctx), accountID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account")
	}

	stored, err := r.decoder.Account(row)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account")
	}

	return stored, nil
}

func (r *AccountRepo) GetLockByAccountID(
	ctx context.Context,
	accountID ids.AccountID,
) (*account.Account, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.AccountGetLockByAccountID(ctx, client, accountID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking account")
	}

	stored, err := r.decoder.Account(row)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account")
	}

	return stored, nil
}

// UpdateProjection writes the active half the signer process owns. The zero-
// rows result is the caller's to classify: this method reports how many rows
// it touched and refuses nothing on its own, because the projection's
// precondition (the account exists and was read under a lock) is a decision
// the caller already made when it took that lock.
func (r *AccountRepo) UpdateProjection(ctx context.Context, value *account.Account) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.AccountUpdateProjection(ctx, client, r.encoder.AccountProjection(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating account projection")
	}

	return affected, nil
}

// SelectAll lists node-wide accounts. Authentication and role checks happen
// above storage; accounts are not partitioned by requesting user.

func (r *AccountRepo) SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*account.Account, error) {
	rows, err := r.sql.AccountSelectAll(ctx, r.database.client(ctx), sqlc.AccountSelectAllParams{
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing accounts")
	}

	stored, err := r.decoder.Accounts(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding accounts")
	}

	return stored, nil
}

// CountUnfinishedByVault reports how many accounts of one vault are still
// provisioning. It is the admission gate's read, and it is meaningful only
// under the lock the admission already holds: without one, two admissions each
// read zero and both insert, which is what
// accounts_one_provisioning_per_vault_key then refuses.
func (r *AccountRepo) CountUnfinishedByVault(ctx context.Context, vaultID ids.VaultID) (int64, error) {
	count, err := r.sql.AccountCountUnfinishedByVault(ctx, r.database.client(ctx), vaultID.UUID())
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting the vault's unfinished accounts")
	}

	return count, nil
}

func (r *AccountRepo) Count(ctx context.Context) (int64, error) {
	count, err := r.sql.AccountCount(ctx, r.database.client(ctx))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting accounts")
	}

	return count, nil
}

func (r *AccountRepo) CountNonterminal(ctx context.Context) (int64, error) {
	count, err := r.sql.AccountCountNonterminal(ctx, r.database.client(ctx))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting nonterminal accounts")
	}

	return count, nil
}

// classifyInsert reads the account insert's outcome: whether a row was
// inserted, and why not when none was.
//
// The vault index is named rather than left to the SQLSTATE. The insert
// targets ON CONFLICT (account_id), so accounts_one_provisioning_per_vault_key
// is the ONE other way the statement can fail on uniqueness, and it means
// exactly one thing -- another account of this vault has not finished its key
// generation. It is typed here rather than left as a storage failure because
// the caller answers a manager with it.
func (r *AccountRepo) classifyInsert(
	ctx context.Context, value *account.Account, err error,
) (bool, error) {
	if constraintViolation(err, constraintOneUnfinishedAccountPerVault) {
		return false, werr.Wrapf(
			errorz.VaultAccountInProgress,
			"vault %s already has an unfinished account",
			value.VaultID,
		)
	}

	if errors.Is(err, pgx.ErrNoRows) {
		return false, r.resolveInsertConflict(ctx, value)
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting account")
	}

	return true, nil
}

// resolveInsertConflict names the reason an account insert matched nothing.
// The only conflict axes are the account id and the manifest hash bound to
// it; both refusals carry errorz.AccountImmutableMismatch, which is the
// identity the admission path classifies by. A nil answer is convergence on
// the row that is already there.
func (r *AccountRepo) resolveInsertConflict(ctx context.Context, value *account.Account) error {
	existing, findErr := r.GetByAccountID(ctx, value.AccountID)
	if findErr != nil {
		return findErr
	}
	if existing != nil && existing.SameImmutableInput(value) {
		return nil
	}
	if existing != nil {
		return werr.Wrapf(errorz.AccountImmutableMismatch, "account id was reused with different immutable input")
	}

	return werr.Wrapf(errorz.StorageFailure, "account insert conflicted with a row no longer readable")
}
