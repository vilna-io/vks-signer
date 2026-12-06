package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type VaultRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewVaultRepo(database *Database) *VaultRepo {
	return &VaultRepo{database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert adopts a vault manifest as a fresh invitation, ON CONFLICT DO
// NOTHING first: a Hub re-announcing the very same manifest is an ordinary
// event, not a failure, and a conflict naming a different manifest under a
// reused identity is a VaultImmutableMismatch the announce path classifies
// by that identity.
func (r *VaultRepo) Insert(ctx context.Context, value *vault.Vault) (bool, error) {
	_, err := r.sql.VaultInsert(ctx, r.database.client(ctx), r.encoder.VaultInsert(value))
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting vault")
	}

	return r.resolveInsertConflict(ctx, value)
}

func (r *VaultRepo) GetByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, error) {
	row, err := r.sql.VaultFindByVaultID(ctx, r.database.client(ctx), vaultID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault")
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, nil
}

func (r *VaultRepo) GetByVaultHash(ctx context.Context, vaultHash string) (*vault.Vault, error) {
	row, err := r.sql.VaultFindByVaultHash(ctx, r.database.client(ctx), vaultHash)
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault by hash")
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, nil
}

func (r *VaultRepo) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.VaultGetLockByVaultID(ctx, client, vaultID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking vault")
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, nil
}

func (r *VaultRepo) UpdateDecision(ctx context.Context, value *vault.Vault) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.VaultUpdateDecision(ctx, client, r.encoder.VaultDecision(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating vault decision")
	}

	return affected, nil
}

// SelectAll pages the state-filtered collection.
func (r *VaultRepo) SelectAll(
	ctx context.Context,
	pager paging.PagerSQL,
	states ...vault.State,
) ([]*vault.Vault, error) {
	rows, err := r.sql.VaultSelectAll(ctx, r.database.client(ctx), sqlc.VaultSelectAllParams{
		States:  stateNames(states),
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing vaults")
	}

	stored, err := r.decoder.Vaults(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vaults")
	}

	return stored, nil
}

func (r *VaultRepo) Count(ctx context.Context, states ...vault.State) (int64, error) {
	count, err := r.sql.VaultCount(
		ctx,
		r.database.client(ctx),
		stateNames(states),
	)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting vaults")
	}

	return count, nil
}

// ExpireSweep retires invitations whose window elapsed without a manager
// decision. It runs on the plain client, not a caller's transaction: the
// sweep is a background repair over every due row at once, and nothing
// downstream reads the rows it touched inside the same transaction.
func (r *VaultRepo) ExpireSweep(ctx context.Context, now time.Time) (int64, error) {
	affected, err := r.sql.VaultExpireSweep(ctx, r.database.client(ctx), encodeTimestamp(now))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "expiring vault invitations")
	}

	return affected, nil
}

// resolveInsertConflict names the reason a vault insert matched nothing: a
// vault id reused with a different manifest, or a vault hash reused by a
// different id. Both carry errorz.VaultImmutableMismatch — the announce path
// classifies them by that identity, and the two-way distinction below is
// never read separately anywhere else in the tree.
func (r *VaultRepo) resolveInsertConflict(ctx context.Context, value *vault.Vault) (bool, error) {
	existing, findErr := r.GetByVaultID(ctx, value.VaultID)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil && existing.SameImmutableInput(value) {
		return false, nil
	}
	if existing != nil {
		return false, werr.Wrapf(errorz.VaultImmutableMismatch, "vault id was reused with different immutable input")
	}

	existing, findErr = r.GetByVaultHash(ctx, value.VaultHash)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil && existing.SameManifest(value) {
		return false, nil
	}
	if existing != nil {
		return false, werr.Wrapf(errorz.VaultImmutableMismatch, "vault hash was reused by a different manifest")
	}

	return false, werr.Wrapf(errorz.StorageFailure, "vault insert conflicted with a row no longer readable")
}
