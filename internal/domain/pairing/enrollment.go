package pairing

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// PendingEnrollment is the safe public projection of the one in-memory
// enrollment attempt an API process may hold. It
// carries what a manager compares before confirming — the Hub's identity, its
// fingerprint, the challenge and the relay endpoint — and nothing a manager
// could not already be shown. The enrollment token is deliberately absent:
// this value is returned to the browser, and the token never is.
type PendingEnrollment struct {
	HubID               ids.HubID
	IdentityPublicKey   []byte
	IdentityFingerprint string
	Challenge           []byte
	Endpoint            string
	ExpiresAt           time.Time
}

// Clone returns an independently owned projection.
func (p *PendingEnrollment) Clone() *PendingEnrollment {
	if p == nil {
		return nil
	}

	result := *p
	result.IdentityPublicKey = bytes.Clone(p.IdentityPublicKey)
	result.Challenge = bytes.Clone(p.Challenge)

	return &result
}

// EnrollmentBegin is what a Hub answers to the first half of pairing. The Hub
// does not consume the token here, so the same token answers the same values
// for every valid retry.
type EnrollmentBegin struct {
	IsCompleted       bool
	HubID             ids.HubID
	IdentityPublicKey []byte
	Challenge         []byte
	RelayAddress      string
	ExpiresAt         time.Time
}

// EnrollmentSubmission is the identity-signed bundle the signer sends to
// complete an enrollment. Token is the raw enrollment credential and is the
// one field of this value that must never be logged, stored or echoed.
type EnrollmentSubmission struct {
	Token               string
	SignerID            ids.SignerID
	IdentityPublicKey   []byte
	EncryptionPublicKey []byte
	SignedAtUnixMs      int64
	ChallengeSignature  []byte
}

// EnrollmentCompletion is what a Hub answers to the second half of pairing.
// Every field must be byte-for-byte what EnrollmentBegin already returned;
// the caller, not this type, is what refuses a pairing whose halves disagree.
type EnrollmentCompletion struct {
	HubID             ids.HubID
	IdentityPublicKey []byte
	RelayAddress      string
}
