package account

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Certificate is the two-round certificate of one account key epoch: the
// certificate bytes and the acceptance bytes this signer signed for it. The
// row is append-only by (account, key epoch) -- a second, different
// certificate for one epoch is a conflict, never an overwrite.
type Certificate struct {
	AccountID        ids.AccountID
	KeyEpoch         int64
	CertificateBytes []byte
	CertificateHash  string
	AcceptanceBytes  []byte
	AcceptanceHash   string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Clone returns a deep copy, safe to hand to a path that mutates the artifact
// bytes without exposing the caller's copy to the change.
func (c *Certificate) Clone() *Certificate {
	if c == nil {
		return nil
	}
	result := *c
	result.CertificateBytes = bytes.Clone(c.CertificateBytes)
	result.AcceptanceBytes = bytes.Clone(c.AcceptanceBytes)

	return &result
}

// SameImmutableInput reports whether two certificate rows are two readings of
// one certificate rather than a conflicting reuse of the epoch: same account,
// same epoch, same hashes and byte-identical artifacts.
func (c *Certificate) SameImmutableInput(other *Certificate) bool {
	if c == nil || other == nil {
		return false
	}

	return c.AcceptanceHash == other.AcceptanceHash && c.CertificateHash == other.CertificateHash &&
		c.AccountID == other.AccountID && c.KeyEpoch == other.KeyEpoch &&
		bytes.Equal(c.CertificateBytes, other.CertificateBytes) &&
		bytes.Equal(c.AcceptanceBytes, other.AcceptanceBytes)
}
