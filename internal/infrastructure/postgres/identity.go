package postgres

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// IdentityRepo persists the encrypted identity singleton. It never sees a
// decrypted private key: only public metadata and opaque sealed values cross
// this adapter.
type IdentityRepo struct {
	Handle

	sql *sqlc.Queries
}

func NewIdentityRepo(handle Handle) *IdentityRepo {
	return &IdentityRepo{Handle: handle, sql: sqlc.New()}
}

// Get reads the identity singleton, or false while this signer has none: the
// state of a first boot.
func (r *IdentityRepo) Get(ctx context.Context) (*domainsigner.Bundle, bool, error) {
	row, found, err := lookup(r.sql.SignerIdentityFind(ctx, r.Client(ctx)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting signer identity")
	}
	if !found {
		return nil, false, nil
	}

	bundle, err := decodeIdentity(row)
	if err != nil {
		return nil, false, err
	}

	return bundle, true, nil
}

// Insert atomically installs the singleton and reports a concurrent winner
// without updating or replacing it.
func (r *IdentityRepo) Insert(ctx context.Context, bundle *domainsigner.Bundle) (bool, error) {
	params, err := encodeIdentity(bundle)
	if err != nil {
		return false, err
	}

	_, err = r.sql.SignerIdentityInsert(ctx, r.Client(ctx), params)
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
		CreatedAt:             pgconv.Timestamptz(createdAt),
		UpdatedAt:             pgconv.Timestamptz(createdAt),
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
		CreatedAtUnixMs:     pgconv.UTC(row.CreatedAt).UnixMilli(),
	}, nil
}
