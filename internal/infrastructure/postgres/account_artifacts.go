package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// EpochRepo persists one account's epoch rows: the immutable axis every
// ceremony, material and certificate of an epoch hangs from.
type EpochRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewEpochRepo(database *Database) *EpochRepo {
	return &EpochRepo{database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert adopts a later epoch. The first epoch does not pass through here --
// it is born with its account in AccountRepo.Create's single transaction --
// so a conflict on this path is a reuse of an existing axis, never the
// creation-order circle.
func (r *EpochRepo) Insert(ctx context.Context, value *account.Epoch) (bool, error) {
	_, err := r.sql.AccountEpochInsert(ctx, r.database.client(ctx), r.encoder.EpochInsert(value))
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting account epoch")
	}

	existing, findErr := r.GetByAccountIDAndKeyEpoch(ctx, value.AccountID, value.KeyEpoch)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil && existing.SameImmutableInput(value) {
		return false, nil
	}

	return false, werr.Wrapf(errorz.AccountImmutableMismatch, "account epoch was reused with different input")
}

func (r *EpochRepo) GetByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Epoch, error) {
	row, err := r.sql.AccountEpochFindByAccountIDAndKeyEpoch(
		ctx, r.database.client(ctx), sqlc.AccountEpochFindByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		})
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account epoch")
	}

	return r.decoder.Epoch(row), nil
}

func (r *EpochRepo) GetLockByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Epoch, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.AccountEpochGetLockByAccountIDAndKeyEpoch(
		ctx, client, sqlc.AccountEpochGetLockByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		})
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking account epoch")
	}

	return r.decoder.Epoch(row), nil
}

func (r *EpochRepo) UpdateState(ctx context.Context, value *account.Epoch) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.AccountEpochUpdateState(ctx, client, r.encoder.EpochState(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating account epoch state")
	}

	return affected, nil
}

// Close terminates every open epoch of an account. The schema admits one open
// epoch today; updating by account keeps the closure complete if later key
// epochs were prepared before the control arrived.
func (r *EpochRepo) Close(
	ctx context.Context,
	accountID ids.AccountID,
	reason string,
	updatedAt time.Time,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}

	affected, err := r.sql.AccountEpochClose(ctx, client, sqlc.AccountEpochCloseParams{
		AccountID:   accountID.UUID(),
		FailureCode: pgtype.Text{String: reason, Valid: true},
		UpdatedAt:   encodeTimestamp(updatedAt),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "closing account epochs")
	}

	return affected, nil
}

func (r *EpochRepo) ListByAccountID(ctx context.Context, accountID ids.AccountID) ([]*account.Epoch, error) {
	rows, err := r.sql.AccountEpochListByAccountID(ctx, r.database.client(ctx), accountID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing account epochs")
	}

	return r.decoder.Epochs(rows), nil
}

// MaterialRepo persists one account epoch's sealed key material. It never
// sees a decrypted share: only the sealed bytes and the public key they
// answer to cross this adapter.
type MaterialRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewMaterialRepo(database *Database) *MaterialRepo {
	return &MaterialRepo{database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

func (r *MaterialRepo) Insert(ctx context.Context, value *account.Material) (bool, error) {
	_, err := r.sql.KeyMaterialInsert(ctx, r.database.client(ctx), r.encoder.MaterialInsert(value))
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting key material")
	}

	existing, findErr := r.GetByAccountIDAndKeyEpoch(ctx, value.AccountID, value.KeyEpoch)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil && existing.SameImmutableInput(value) {
		return false, nil
	}

	return false, werr.Wrapf(errorz.AccountMaterialConflict, "key material was reused with different immutable input")
}

func (r *MaterialRepo) GetByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, error) {
	row, err := r.sql.KeyMaterialFindByAccountIDAndKeyEpoch(
		ctx, r.database.client(ctx), sqlc.KeyMaterialFindByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		})
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting key material")
	}

	return r.decoder.Material(row), nil
}

func (r *MaterialRepo) GetLockByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Material, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.KeyMaterialGetLockByAccountIDAndKeyEpoch(
		ctx, client, sqlc.KeyMaterialGetLockByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		})
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking key material")
	}

	return r.decoder.Material(row), nil
}

func (r *MaterialRepo) UpdateState(ctx context.Context, value *account.Material) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.KeyMaterialUpdateState(ctx, client, r.encoder.MaterialState(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating key material state")
	}

	return affected, nil
}

// Abandon marks pending shares without opening or deleting their sealed
// bytes. Material already active, retired, quarantined, or abandoned is left
// untouched.
func (r *MaterialRepo) Abandon(
	ctx context.Context,
	accountID ids.AccountID,
	updatedAt time.Time,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}

	affected, err := r.sql.KeyMaterialAbandonByAccount(ctx, client, sqlc.KeyMaterialAbandonByAccountParams{
		AccountID: accountID.UUID(), UpdatedAt: encodeTimestamp(updatedAt),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "abandoning pending key material")
	}

	return affected, nil
}

// CertificateRepo persists the two-round certificate of an account key
// epoch. The table is append-only by (account, key epoch): a second,
// different certificate for one epoch is a conflict this adapter surfaces,
// never an overwrite.
type CertificateRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewCertificateRepo(database *Database) *CertificateRepo {
	return &CertificateRepo{
		database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(),
	}
}

func (r *CertificateRepo) Insert(ctx context.Context, value *account.Certificate) (bool, error) {
	_, err := r.sql.AccountCertificateInsert(
		ctx, r.database.client(ctx), r.encoder.CertificateInsert(value))
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting account certificate")
	}

	existing, findErr := r.GetByAccountIDAndKeyEpoch(ctx, value.AccountID, value.KeyEpoch)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil && existing.SameImmutableInput(value) {
		return false, nil
	}

	return false, werr.Wrapf(
		errorz.AccountCertificateConflict,
		"account certificate was reused with different immutable input",
	)
}

func (r *CertificateRepo) GetByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Certificate, error) {
	row, err := r.sql.AccountCertificateFindByAccountIDAndKeyEpoch(
		ctx, r.database.client(ctx), sqlc.AccountCertificateFindByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		})
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account certificate")
	}

	return r.decoder.Certificate(row), nil
}

func (r *CertificateRepo) GetByHash(ctx context.Context, certificateHash string) (*account.Certificate, error) {
	row, err := r.sql.AccountCertificateFindByHash(ctx, r.database.client(ctx), certificateHash)
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account certificate by hash")
	}

	return r.decoder.Certificate(row), nil
}

// CeremonyAttemptRepo persists the Hub-minted ceremony attempts this signer
// adopted, on the (account, key epoch) axis each attempt runs over.
type CeremonyAttemptRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewCeremonyAttemptRepo(database *Database) *CeremonyAttemptRepo {
	return &CeremonyAttemptRepo{
		database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(),
	}
}

func (r *CeremonyAttemptRepo) Insert(ctx context.Context, value *account.Attempt) (bool, error) {
	_, err := r.sql.CeremonyAttemptInsert(ctx, r.database.client(ctx), r.encoder.AttemptInsert(value))
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting ceremony attempt")
	}

	existing, findErr := r.GetByAttemptID(ctx, value.AttemptID)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil {
		if existing.SameImmutableInput(value) {
			return false, nil
		}

		return false, werr.Wrapf(
			errors.Join(errorz.AccountImmutableMismatch, account.ErrAttemptConflict),
			"ceremony attempt id was reused with different immutable input",
		)
	}

	// No row under this identifier, so the no-op insert was not this id's own
	// conflict as the read above it could see: ON CONFLICT DO NOTHING swallows
	// the one-live-attempt lease over the account epoch exactly as silently as
	// it swallows the primary key, and a foreign key raises instead of no-op.
	//
	// One other silent shape remains, and it is not the lease: the lease
	// covers dkg and activation only (ceremony_attempts_one_live_per_epoch_kind
	// is partial), so for kind = 'signing' what a no-op with no readable row
	// leaves is a CONCURRENT insert of this same identifier whose transaction
	// has not committed yet -- invisible to this read at READ COMMITTED. That
	// one is answered retryably too, and correctly: if the committing writer's
	// input differs, the identifier-reuse security event is not lost, only
	// deferred to the Hub's retry, where the row IS readable and
	// ErrAttemptConflict is raised with its evidence.
	//
	// Either way it is the remint question rather than identifier reuse: a
	// fresh id that lost the race for one live slot is an ordinary refusal of a
	// legal question, and reporting it as reuse would have the caller file a
	// security event the Hub never earned. So the answer carries
	// ErrAttemptStillLive as well, for the same reason the in-Go check
	// above this layer carries it: the slot is held by an attempt that has not
	// finished, so the refusal ends by itself. Reporting only
	// ErrAttemptNotRemintable made the worker answer STALE_ATTEMPT, which the
	// Hub reads as "this work is over" — and the replacement it was entitled
	// to mint would be closed because two fresh identifiers raced for one live
	// slot.
	return false, werr.Wrapf(
		errors.Join(errorz.AccountAttemptNotRemintable, account.ErrAttemptStillLive, account.ErrAttemptNotRemintable),
		"another live attempt holds this account epoch",
	)
}

func (r *CeremonyAttemptRepo) GetByAttemptID(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, error) {
	row, err := r.sql.CeremonyAttemptFindByAttemptID(ctx, r.database.client(ctx), attemptID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting ceremony attempt")
	}

	return r.decoder.Attempt(row), nil
}

func (r *CeremonyAttemptRepo) GetLockByAttemptID(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.CeremonyAttemptGetLockByAttemptID(ctx, client, attemptID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking ceremony attempt")
	}

	return r.decoder.Attempt(row), nil
}

func (r *CeremonyAttemptRepo) UpdateOutcome(ctx context.Context, value *account.Attempt) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.CeremonyAttemptUpdateOutcome(ctx, client, r.encoder.AttemptOutcome(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating ceremony attempt outcome")
	}

	return affected, nil
}

// SelectOthersForKind lists the same-axis attempts of one kind around the
// named one: the remint rule's read half, which decides whether a new
// attempt id may be adopted for an account epoch that already answered.
func (r *CeremonyAttemptRepo) SelectOthersForKind(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
	kind account.AttemptKind,
	exclude ids.AttemptID,
) ([]*account.Attempt, error) {
	rows, err := r.sql.CeremonyAttemptSelectOthersForKind(
		ctx, r.database.client(ctx), sqlc.CeremonyAttemptSelectOthersForKindParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
			Kind: string(kind), AttemptID: exclude.UUID(),
		})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing same-kind ceremony attempts")
	}

	return r.decoder.Attempts(rows), nil
}
