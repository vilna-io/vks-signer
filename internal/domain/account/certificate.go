package account

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// SignedBytes is an encoded signed artifact as the node stores and answers
// it, with the sha256:<hex> of the bytes.
type SignedBytes struct {
	Bytes []byte
	Hash  string
}

// SignedArtifact is a canonical artifact with the identity signature over
// it, both halves as exact bytes.
type SignedArtifact struct {
	Canonical []byte
	Signature []byte
}

// CertificateRow is the node's record of one account certificate at one key
// epoch: the certificate hash with the vault version it stands in, the
// node's own acceptance of it, the final certificate file once the node holds
// it and the node's signed statement that it stored that file. Acceptance is
// nil for a certificate the node signed no acceptance of: a base a new holder
// stores, or a final it holds no seat in. File is nil until the node holds
// the final, and Stored is set only beside a File. AcceptedAt is set with
// Acceptance and StoredAt with File.
type CertificateRow struct {
	AccountID       ids.AccountID
	KeyEpoch        int64
	VaultID         ids.VaultID
	VaultHash       string
	CertificateHash string
	File            []byte
	Acceptance      *SignedBytes
	Stored          *SignedArtifact
	AcceptedAt      time.Time
	StoredAt        time.Time
}

// Counts are the node's three window counts of one account at one instant:
// the change runs it admitted, the self-tests it adopted and the acceptances
// it signed within each count's window. A count whose window ended is zero.
type Counts struct {
	Runs        int32
	SelfTests   int32
	Acceptances int32
}
