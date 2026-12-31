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
