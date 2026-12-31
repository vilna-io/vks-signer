package postgres

import (
	"context"
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type AuditEventRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewAuditEventRepo(handle Handle) *AuditEventRepo {
	return &AuditEventRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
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
	client := r.TxClient(ctx)

	err := r.sql.AuditChainLock(ctx, client, auditChainLockKey)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "serializing the audit chain")
	}

	return nil
}

// Insert appends a new audit event; database uniqueness prevents chain rewrites.
func (r *AuditEventRepo) Insert(ctx context.Context, value *audit.Event) error {
	params, err := r.encoder.AuditInsert(value)
	if err != nil {
		return werr.Wrapf(err, "encoding audit event")
	}

	_, err = r.sql.AuditEventInsert(ctx, r.Client(ctx), params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "appending audit event")
	}

	return nil
}

func (r *AuditEventRepo) GetLatestBySignerID(ctx context.Context, signerID ids.SignerID) (*audit.Event, bool, error) {
	row, found, err := lookup(r.sql.AuditEventFindLatestBySignerID(ctx, r.Client(ctx), signerID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting latest audit event")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.AuditEvent(row), true, nil
}

func (r *AuditEventRepo) GetLatestByAccountID(
	ctx context.Context, accountID ids.AccountID,
) (*audit.Event, bool, error) {
	row, found, err := lookup(r.sql.AuditEventFindLatestByAccountID(ctx, r.Client(ctx), pgconv.UUID(accountID.UUID())))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting latest account audit event")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.AuditEvent(row), true, nil
}

// ErrEventTypeNotRecordedOnce reports a lookup by type and payload of an
// event type outside audit.RecordedOnceTypes. The index and the statement
// cover only those types, so the lookup could not tell an absent event from
// one it does not search.
var ErrEventTypeNotRecordedOnce = errors.New("the event type is not recorded once per fact")

// FindByTypeAndPayload reads the earliest event of the type with the payload
// hash; false when there is none. It serves only audit.RecordedOnceTypes,
// over the index that covers them, and refuses any other type with
// ErrEventTypeNotRecordedOnce rather than answer that nothing was found.
func (r *AuditEventRepo) FindByTypeAndPayload(
	ctx context.Context, eventType audit.EventType, payloadHash string,
) (*audit.Event, bool, error) {
	if !eventType.RecordedOnce() {
		return nil, false, werr.Wrapf(ErrEventTypeNotRecordedOnce, "finding an audit event of type %q", eventType)
	}

	row, found, err := lookup(r.sql.AuditEventFindByTypeAndPayload(ctx, r.Client(ctx),
		sqlc.AuditEventFindByTypeAndPayloadParams{EventType: string(eventType), EventPayloadHash: payloadHash}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "finding an audit event")
	}

	if !found {
		return nil, false, nil
	}

	return r.decoder.AuditEvent(row), true, nil
}

// SelectAll lists the node's audit chain. Authentication and role checks
// happen above storage; events are not partitioned by requesting user.

func (r *AuditEventRepo) SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*audit.Event, error) {
	rows, err := r.sql.AuditEventSelectAll(ctx, r.Client(ctx), sqlc.AuditEventSelectAllParams{
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing audit events")
	}

	return r.decoder.AuditEvents(rows), nil
}

func (r *AuditEventRepo) Count(ctx context.Context) (int64, error) {
	count, err := r.sql.AuditEventCount(ctx, r.Client(ctx))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting audit events")
	}

	return count, nil
}
