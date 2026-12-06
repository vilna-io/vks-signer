package postgres

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// IdentityRepo persists the encrypted identity singleton. It never sees a
// decrypted private key: only public metadata and opaque sealed values cross
// this adapter.
type IdentityRepo struct {
	database *Database
	sql      *sqlc.Queries
}

func NewIdentityRepo(database *Database) *IdentityRepo {
	return &IdentityRepo{database: database, sql: sqlc.New()}
}

func (r *IdentityRepo) Get(ctx context.Context) (*domainsigner.Bundle, error) {
	row, err := r.sql.SignerIdentityFind(ctx, r.database.client(ctx))
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // the singleton's absence is the first-boot state.
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting signer identity")
	}

	return decodeIdentity(row)
}

// Insert atomically installs the singleton and reports a concurrent winner
// without updating or replacing it.
func (r *IdentityRepo) Insert(ctx context.Context, bundle *domainsigner.Bundle) (bool, error) {
	params, err := encodeIdentity(bundle)
	if err != nil {
		return false, err
	}

	_, err = r.sql.SignerIdentityInsert(ctx, r.database.client(ctx), params)
	if uniqueViolation(err) {
		return false, nil
	}
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting signer identity")
	}

	return true, nil
}

func encodeIdentity(bundle *domainsigner.Bundle) (sqlc.SignerIdentityInsertParams, error) {
	if bundle == nil {
		// backend.failure, not a request code: the bundle is minted in this
		// process at start-up and never read off the wire, so an absent one
		// is a programming error, not a client's argument.
		return sqlc.SignerIdentityInsertParams{}, werr.Wrapf(errorz.BackendFailure, "signer identity is absent")
	}

	createdAt := time.UnixMilli(bundle.CreatedAtUnixMs).UTC()

	return sqlc.SignerIdentityInsertParams{
		SignerID:              bundle.SignerID.UUID(),
		PartyName:             bundle.PartyName,
		IdentityPublicKey:     bytes.Clone(bundle.IdentityPublicKey),
		IdentityFingerprint:   string(bundle.IdentityPublicKey.Fingerprint()),
		EncryptionPublicKey:   bytes.Clone(bundle.EncryptionPublicKey),
		EncryptionFingerprint: string(bundle.EncryptionPublicKey.Fingerprint()),
		SealedIdentityKey:     bundle.SealedIdentityKey.Encode(),
		SealedEncryptionKey:   bundle.SealedEncryptionKey.Encode(),
		CreatedAt:             encodeTimestamp(createdAt),
		UpdatedAt:             encodeTimestamp(createdAt),
	}, nil
}

func decodeIdentity(row sqlc.SignerIdentity) (*domainsigner.Bundle, error) {
	identityPublic := identity.PublicKey(bytes.Clone(row.IdentityPublicKey))
	if got := string(identityPublic.Fingerprint()); got != row.IdentityFingerprint {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored identity fingerprint does not match public key")
	}
	encryptionPublic := envelope.EncryptionPublicKey(bytes.Clone(row.EncryptionPublicKey))
	if got := string(encryptionPublic.Fingerprint()); got != row.EncryptionFingerprint {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored encryption fingerprint does not match public key")
	}

	sealedIdentity, err := secret.DecodeSealed(row.SealedIdentityKey)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding sealed identity key")
	}
	sealedEncryption, err := secret.DecodeSealed(row.SealedEncryptionKey)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding sealed encryption key")
	}
	if !row.CreatedAt.Valid {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored identity has no creation timestamp")
	}

	return &domainsigner.Bundle{
		SignerID:            ids.SignerID(row.SignerID),
		PartyName:           row.PartyName,
		IdentityPublicKey:   identityPublic,
		EncryptionPublicKey: encryptionPublic,
		SealedIdentityKey:   sealedIdentity,
		SealedEncryptionKey: sealedEncryption,
		CreatedAtUnixMs:     row.CreatedAt.Time.UTC().UnixMilli(),
	}, nil
}

func uniqueViolation(err error) bool {
	var postgresError *pgconn.PgError

	//nolint:revive // errors.As must establish postgresError before its code can be read.
	return errors.As(err, &postgresError) && postgresError.Code == "23505"
}

// The unique indexes this package classifies by name. A name is the only thing
// that tells two unique violations of one statement apart, and a caller that
// matched on the SQLSTATE alone would answer the same refusal for both.
const constraintOneUnfinishedAccountPerVault = "accounts_one_provisioning_per_vault_key"

// constraintViolation reports whether err is a unique violation of one named
// constraint.
func constraintViolation(err error, constraint string) bool {
	var postgresError *pgconn.PgError

	//nolint:revive // errors.As must establish postgresError before its fields can be read.
	return errors.As(err, &postgresError) &&
		postgresError.Code == "23505" &&
		postgresError.ConstraintName == constraint
}
