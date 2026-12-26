package account

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaxAcceptanceBytes bounds the encoded signed acceptance the node stores and
// answers for one account.
const MaxAcceptanceBytes = 2048

// Acceptance is the node's acceptance of an account at its mark: the greatest
// key epoch it signed a certificate of, the certificate it signed there and
// the signed acceptance it answers for it. It needs no account row, because a
// node signs before it holds the account's state.
type Acceptance struct {
	AccountID ids.AccountID
	VaultID   ids.VaultID
	// KeyEpoch is the mark.
	KeyEpoch uint64
	// CertificateHash is the sha256:<hex> of the certificate signed at the mark.
	CertificateHash string
	// Bytes is the encoded signed acceptance, as answered.
	Bytes []byte
	// Hash is the sha256:<hex> of Bytes.
	Hash       string
	AcceptedAt time.Time
}

// AcceptanceVerdict is what the node does with a certificate it is asked to
// accept, judged against its stored acceptance.
//
// ENUM(sign, resend, refuse)
//
//go:generate go tool go-enum --values
type AcceptanceVerdict string

// JudgeAcceptance decides from the stored acceptance whether the node may
// accept the certificate of keyEpoch with certificateHash. The node signs one
// acceptance per account and key epoch, and only above its mark: with no
// stored acceptance or an epoch above the mark it signs; at the mark it sends
// the stored acceptance again when the certificate is the one it signed there;
// another certificate at the mark, or any epoch below it, is refused. How far
// above the mark an epoch may lie is not this rule's to bound.
func JudgeAcceptance(stored *Acceptance, keyEpoch uint64, certificateHash string) AcceptanceVerdict {
	switch {
	case stored == nil || keyEpoch > stored.KeyEpoch:
		return AcceptanceVerdictSign
	case keyEpoch == stored.KeyEpoch && certificateHash == stored.CertificateHash:
		return AcceptanceVerdictResend
	default:
		return AcceptanceVerdictRefuse
	}
}
