package decode

import (
	"bytes"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// TransferTry decodes one try. A negative key epoch and a role this build
// does not name are storage failures: the table's checks refuse both.
func (*Decoder) TransferTry(row sqlc.TransferTry) (*transfer.Try, error) {
	if row.KeyEpoch < 0 || row.BaseKeyEpoch < 0 {
		return nil, werr.Wrapf(errorz.StorageFailure,
			"stored try key epochs %d and %d are out of range", row.KeyEpoch, row.BaseKeyEpoch)
	}

	role, err := transfer.ParseRole(row.Role)
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored try role: %v", err)
	}

	return &transfer.Try{
		AccountID: ids.AccountID(row.AccountID), KeyEpoch: uint64(row.KeyEpoch), VaultID: ids.VaultID(row.VaultID),
		AttemptID: ids.AttemptID(row.AttemptID), Manifest: bytes.Clone(row.ManifestCanonical),
		ManifestHash: row.ManifestHash, TargetHash: row.TargetVaultHash, BaseCertificateHash: row.BaseCertificateHash,
		BaseKeyEpoch: uint64(row.BaseKeyEpoch), Role: role, OwnSeat: row.OwnSeat,
		ExpiresAt: pgconv.UTC(row.ExpiresAt), AdmittedAt: pgconv.UTC(row.AdmittedAt),
		Attestation:    transferSigned(row.AttestationCanonical, row.AttestationSignature),
		KeyAttestation: transferSigned(row.KeyAttestationCanonical, row.KeyAttestationSignature),
	}, nil
}

// transferSigned is the signed artifact of a pair of nullable columns, nil when
// they hold none: the table's shape checks set both or neither.
func transferSigned(canonicalBytes, signature []byte) *transfer.Signed {
	if canonicalBytes == nil {
		return nil
	}

	return &transfer.Signed{Canonical: bytes.Clone(canonicalBytes), IdentitySignature: bytes.Clone(signature)}
}

// TransferAnswer decodes one answer. A negative key epoch is a storage
// failure: the try's check refuses one.
func (*Decoder) TransferAnswer(row sqlc.TransferAnswer) (*transfer.Answer, error) {
	if row.KeyEpoch < 0 {
		return nil, werr.Wrapf(errorz.StorageFailure, "stored answer key epoch %d is out of range", row.KeyEpoch)
	}

	return &transfer.Answer{
		AccountID:  ids.AccountID(row.AccountID),
		KeyEpoch:   uint64(row.KeyEpoch),
		Seat:       row.Seat,
		AttemptID:  ids.AttemptID(row.AttemptID),
		BackupHash: row.BackupHash,
		Refusal:    row.Refusal.String,
		Part: transfer.Signed{
			Canonical:         bytes.Clone(row.PartCanonical),
			IdentitySignature: bytes.Clone(row.PartSignature),
		},
		StoredAt: pgconv.UTC(row.StoredAt),
	}, nil
}

// StoredCopy decodes a copy the node holds with its round's vault, version
// and key set. The key set must have the hash stored with the round: an entry
// rewritten after the round was stored is a storage failure.
func (*Decoder) StoredCopy(
	row sqlc.BackupCopyFindForRestoreRow,
	keys []sqlc.BackupRoundKey,
) (*transfer.StoredCopy, error) {
	set, err := keySet(row.VaultID, row.VaultHash, row.KeySetHash, keys)
	if err != nil {
		return nil, err
	}

	entries := make([]transfer.KeyEntry, 0, len(set.Entries))
	for _, entry := range set.Entries {
		entries = append(entries, transfer.KeyEntry{
			Seat: entry.Seat, SignerID: ids.SignerID(entry.SignerID), Issue: entry.Issue,
		})
	}

	return &transfer.StoredCopy{
		Copy: transfer.Signed{
			Canonical: bytes.Clone(row.Canonical), IdentitySignature: bytes.Clone(row.IdentitySignature),
		},
		RoundID: ids.RoundID(row.RoundID), VaultID: ids.VaultID(row.VaultID), VaultHash: row.VaultHash,
		KeySetHash: row.KeySetHash, Keys: entries,
	}, nil
}
