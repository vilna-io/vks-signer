package postgres

import (
	"context"
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type AuditEventRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewAuditEventRepo(database *Database) *AuditEventRepo {
	return &AuditEventRepo{database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// auditChainLockKey identifies this signer's audit chain in PostgreSQL's
// advisory-lock space. One value, not one per signer: the schema holds
// signer_identity to a single row (signer_identity_singleton_key), so a
// database has exactly one chain and a per-signer key would be a distinction
// nothing here can produce.
const auditChainLockKey int64 = 0x5653_474e_4155_4401

// LockChain serializes this signer's audit chain for the rest of the caller's
// transaction.
//
// The chain head is read with ORDER BY sequence DESC LIMIT 1, and two appends
// reading it concurrently compute the same next sequence: one wins and the
// other dies on the (signer_id, sequence) uniqueness as a storage failure,
// which is not what a second manager decision is. The lock is taken before the
// head is read, so the loser waits instead.
func (r *AuditEventRepo) LockChain(ctx context.Context) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	err = r.sql.AuditChainLock(ctx, client, auditChainLockKey)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "serializing the audit chain")
	}

	return nil
}

// Insert appends a new audit event; database uniqueness prevents chain rewrites.
func (r *AuditEventRepo) Insert(ctx context.Context, value *audit.Event) error {
	_, err := r.sql.AuditEventInsert(ctx, r.database.client(ctx), r.encoder.AuditInsert(value))
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "appending audit event")
	}

	return nil
}

func (r *AuditEventRepo) GetByEventID(ctx context.Context, eventID ids.EventID) (*audit.Event, error) {
	row, err := r.sql.AuditEventFindByEventID(ctx, r.database.client(ctx), eventID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting audit event")
	}

	return r.decoder.AuditEvent(row), nil
}

func (r *AuditEventRepo) GetLatestBySignerID(ctx context.Context, signerID ids.SignerID) (*audit.Event, error) {
	row, err := r.sql.AuditEventFindLatestBySignerID(ctx, r.database.client(ctx), signerID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting latest audit event")
	}

	return r.decoder.AuditEvent(row), nil
}

func (r *AuditEventRepo) GetLatestByAccountID(
	ctx context.Context, accountID ids.AccountID,
) (*audit.Event, error) {
	row, err := r.sql.AuditEventFindLatestByAccountID(ctx, r.database.client(ctx), pgtype.UUID{
		Bytes: accountID.UUID(), Valid: true,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting latest account audit event")
	}

	return r.decoder.AuditEvent(row), nil
}

// SelectAll lists the node's audit chain. Authentication and role checks
// happen above storage; events are not partitioned by requesting user.

func (r *AuditEventRepo) SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*audit.Event, error) {
	rows, err := r.sql.AuditEventSelectAll(ctx, r.database.client(ctx), sqlc.AuditEventSelectAllParams{
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing audit events")
	}

	return r.decoder.AuditEvents(rows), nil
}

func (r *AuditEventRepo) Count(ctx context.Context) (int64, error) {
	count, err := r.sql.AuditEventCount(ctx, r.database.client(ctx))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting audit events")
	}

	return count, nil
}
