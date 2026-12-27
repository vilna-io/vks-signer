package account

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaxAcceptanceBytes bounds the encoded signed acceptance the node stores and
// answers for one account.
const MaxAcceptanceBytes = 2048

// MaxAcceptancesPerCount is the most acceptances of one account above key
// epoch 0 the node signs within one count's life. It bounds the audit
// chain, which gains one event per acceptance, and how fast a hub that
// colludes with one holder can raise the node's mark: on that holder's word
// one acceptance raises it by at most SpentEpochReach plus
// TransferEpochWindow, so the 16 of one count raise it by at most
// 16 × (2^32 + 16). Two counts can meet at one's end, so a short span can
// hold twice as many; over time the rate is 16 per AcceptanceCountLifetime,
// and the greatest storable key epoch stays out of reach for millions of
// years.
const MaxAcceptancesPerCount = 16

// AcceptanceCountLifetime is how long the count of an account's acceptances
// lasts from the first acceptance it counts. The life is the node's own: it
// is never extended, nothing the hub sends ends it early, and replacing
// tries or giving them short windows does not start it again. Past its end
// the count counts as none, and the next acceptance starts a new one.
const AcceptanceCountLifetime = 30 * 24 * time.Hour

// AcceptanceCountEnd is the end of a count of acceptances first taken at
// taken.
func AcceptanceCountEnd(taken time.Time) time.Time {
	return taken.Add(AcceptanceCountLifetime)
}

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
