package postgres

import (
	"context"
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type AccountRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewAccountRepo(handle Handle) *AccountRepo {
	return &AccountRepo{
		Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(),
	}
}

// Create writes an account and its first epoch row inside ONE transaction.
// The pair is a creation-order circle under accounts_active_epoch_fkey --
// DEFERRABLE INITIALLY DEFERRED exactly for this write -- and a caller that
// inserted the two rows on separate connections would hold an account whose
// epoch check fires only at its own COMMIT, far from the code that could
// still write the epoch. Splitting the write is therefore not offered: the
// circle exists only at birth, and Create is the only door through it.
//
// The first result says whether a row was inserted: false means an account
// already holds the id, and the caller reads it back to tell a repeat from a
// reuse. The second says the insert was refused by the vault's unique index
// (accounts_one_provisioning_per_vault_key): another account of this vault has
// not finished its key generation. The two are the only ways the statement can
// fail on uniqueness, and neither is an error here; both leave the unit
// unusable for further statements when the second is true, so the caller ends
// it.
//
//nolint:revive // Two booleans of different meaning; the port names them (created, vaultHeld).
func (r *AccountRepo) Create(
	ctx context.Context, value *account.Account, epoch *account.Epoch,
) (bool, bool, error) {
	if epoch == nil || epoch.AccountID != value.AccountID || epoch.KeyEpoch != value.KeyEpoch {
		// backend.failure, not a request code: the epoch is minted in this
		// process beside the account it belongs to, never read off the wire,
		// so a mismatched pair is a programming error.
		return false, false, werr.Wrapf(errorz.BackendFailure, "first epoch does not match the account it is born with")
	}

	client := r.TxClient(ctx)

	_, err := r.sql.AccountInsert(ctx, client, r.encoder.AccountInsert(value))
	if constraintViolation(err, constraintOneUnfinishedAccountPerVault) {
		return false, true, nil
	}

	created, err := inserted(err)
	if err != nil {
		return false, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting account")
	}
	if !created {
		return false, false, nil
	}

	// The epoch insert matches nothing only if the row is already there, which
	// the account's own insert just made impossible.
	_, err = r.sql.AccountEpochInsert(ctx, client, r.encoder.EpochInsert(epoch))

	_, err = inserted(err)
	if err != nil {
		return false, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting the account's first epoch")
	}

	return true, false, nil
}

func (r *AccountRepo) GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	row, found, err := lookup(r.sql.AccountFindByAccountID(ctx, r.Client(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Account(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account")
	}

	return stored, true, nil
}

func (r *AccountRepo) GetLockByAccountID(
	ctx context.Context,
	accountID ids.AccountID,
) (*account.Account, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.AccountGetLockByAccountID(ctx, client, accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking account")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Account(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account")
	}

	return stored, true, nil
}

// GetNoKeyLock reads the account row and locks it FOR NO KEY UPDATE for the
// rest of the caller's unit: the switch's lock, which leaves free the key
// share an insert referencing the account takes; false when there is no
// row.
func (r *AccountRepo) GetNoKeyLock(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	row, found, err := lookup(r.sql.AccountGetNoKeyLockByAccountID(ctx, r.TxClient(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking account")
	}

	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Account(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account")
	}

	return stored, true, nil
}

// GetShareLock reads the account row and locks it FOR SHARE for the rest of
// the caller's unit: the lock of the unit that ends a signing attempt, which
// waits for the switch of the account and leaves free the key share an
// insert referencing the account takes; false when there is no row.
func (r *AccountRepo) GetShareLock(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error) {
	row, found, err := lookup(r.sql.AccountGetShareLockByAccountID(ctx, r.TxClient(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking account")
	}

	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Account(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding account")
	}

	return stored, true, nil
}

// InsertActive inserts a seat's new holder's account row active, before its
// epoch and certificate rows, which the caller's unit inserts after it: the
// row's references to both are checked when the unit commits. It reports
// whether a row was inserted; false means a row of the account exists.
func (r *AccountRepo) InsertActive(ctx context.Context, value *account.Account) (bool, error) {
	affected, err := r.sql.AccountInsertActive(ctx, r.TxClient(ctx), r.encoder.AccountInsertActive(value))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting an active account")
	}

	return affected == 1, nil
}

// Switch rewrites the account row to the state value holds, from the key
// epoch and state the caller judged under its lock, and reports how many
// rows it rewrote: zero when the row holds another key epoch or state.
func (r *AccountRepo) Switch(
	ctx context.Context, value *account.Account, expectedKeyEpoch int64, expectedState account.State,
) (int64, error) {
	affected, err := r.sql.AccountSwitch(ctx, r.TxClient(ctx),
		r.encoder.AccountSwitch(value, expectedKeyEpoch, expectedState))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "switching the account")
	}

	return affected, nil
}

// UpdateProjection writes the active half the signer process owns. The zero-
// rows result is the caller's to classify: this method reports how many rows
// it touched and refuses nothing on its own, because the projection's
// precondition (the account exists and was read under a lock) is a decision
// the caller already made when it took that lock.
func (r *AccountRepo) UpdateProjection(ctx context.Context, value *account.Account) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.AccountUpdateProjection(ctx, client, r.encoder.AccountProjection(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating account projection")
	}

	return affected, nil
}

// SelectAll lists node-wide accounts. Authentication and role checks happen
// above storage; accounts are not partitioned by requesting user.

func (r *AccountRepo) SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*account.Account, error) {
	rows, err := r.sql.AccountSelectAll(ctx, r.Client(ctx), sqlc.AccountSelectAllParams{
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
	count, err := r.sql.AccountCountUnfinishedByVault(ctx, r.Client(ctx), vaultID.UUID())
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting the vault's unfinished accounts")
	}

	return count, nil
}

// SelectByVaultID lists the accounts of one vault in state provisioning or
// active, ordered by account id. A failed account is left out: it holds no
// key a later version of the vault could leave unsigned. It reads under the
// caller's unit, like the other account reads.
func (r *AccountRepo) SelectByVaultID(ctx context.Context, vaultID ids.VaultID) ([]*account.Account, error) {
	rows, err := r.sql.AccountSelectByVaultID(ctx, r.Client(ctx), vaultID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing the vault's accounts")
	}

	stored, err := r.decoder.Accounts(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the vault's accounts")
	}

	return stored, nil
}

func (r *AccountRepo) Count(ctx context.Context) (int64, error) {
	count, err := r.sql.AccountCount(ctx, r.Client(ctx))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting accounts")
	}

	return count, nil
}

// CountNonterminal counts what the account limit is compared with: the
// accounts in provisioning or active, and every account the node holds no row
// of but a transfer try, once however many epochs its tries name.
func (r *AccountRepo) CountNonterminal(ctx context.Context) (int64, error) {
	count, err := r.sql.AccountCountNonterminal(ctx, r.Client(ctx))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting nonterminal accounts")
	}

	return count, nil
}

// HasTransferState reports whether the node holds a history row or a
// transfer try of the account. Only the signer process can read either.
func (r *AccountRepo) HasTransferState(ctx context.Context, accountID ids.AccountID) (bool, error) {
	found, err := r.sql.AccountHasTransferState(ctx, r.Client(ctx), accountID.UUID())
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the account's transfer state")
	}

	return found, nil
}
